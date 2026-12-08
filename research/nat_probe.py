#!/usr/bin/env python3
"""
Empirical NAT / CGNAT & Dual-Stack Measurement Harness (Research Track 1).

Measures:
  1. Local IPv4 / Global IPv6 interface reachability (bypasses IPv4 CGNAT check).
  2. RFC 5389 / 5780 STUN Mapping Behavior (EIM/Cone vs. EDM/Symmetric vs. Multi-IP CGNAT).
  3. Port Allocation Structure:
     - Port preservation (ext_port == local_port)
     - Sequential / linear stride consistency
     - Carrier-Grade NAT Port Block Allocation (PBA) window detection
     - Normalized delta entropy & recommended PRASP punch strategy
  4. Optional ethical UDP burst / flood-guard sweep against a user-owned echo target
     (NEVER floods public STUN servers).

Zero external dependencies (Python 3.10+ stdlib only). Bandit clean.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import logging
import math
import platform
import secrets
import socket
import statistics
import struct
import sys
import time
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger("nat_probe")

STUN_MAGIC_COOKIE = 0x2112A442
STUN_BINDING_REQUEST = 0x0001
STUN_BINDING_RESPONSE = 0x0101
ATTR_MAPPED_ADDRESS = 0x0001
ATTR_XOR_MAPPED_ADDRESS = 0x0020

ECHO_MAGIC = b"P2PNAT01"

DEFAULT_STUN_SERVERS: list[tuple[str, int]] = [
    ("stun.l.google.com", 19302),
    ("stun1.l.google.com", 19302),
    ("stun.cloudflare.com", 3478),
    ("stun.stunprotocol.org", 3478),
]

DEFAULT_STUN_IPV6_SERVERS: list[tuple[str, int]] = [
    ("stun.l.google.com", 19302),
    ("stun.cloudflare.com", 3478),
]


@dataclass
class StunSample:
    server_host: str
    server_ip: str
    server_port: int
    local_port: int
    ext_ip: str
    ext_port: int
    rtt_ms: float
    family: str


@dataclass
class PatternAnalysis:
    sample_count: int
    unique_ext_ips: int
    port_preserved_ratio: float
    min_port: int
    max_port: int
    port_span: int
    deltas: list[int]
    median_abs_delta: float
    stride_consistency: float
    dominant_stride: int | None
    pba_detected: bool
    pba_estimated_block_size: int | None
    normalized_delta_entropy: float
    classification: str
    recommended_strategy: str


@dataclass
class BurstStepResult:
    target_pps: int
    sent: int
    received: int
    loss_ratio: float
    median_rtt_ms: float | None
    p95_rtt_ms: float | None
    elapsed_s: float


@dataclass
class ProbeReport:
    schema_version: str = "1.0"
    timestamp_utc: str = ""
    isp_label: str = "unspecified"
    os_platform: str = ""
    python_version: str = ""
    local_ipv4_type: str = "unknown"
    global_ipv6_present: bool = False
    ipv6_stun_reachable: bool = False
    ipv6_ext_port_preserved: bool | None = None
    mapping_behavior: str = "UNKNOWN"
    eim_samples: list[dict[str, Any]] = field(default_factory=list)
    port_pattern: dict[str, Any] | None = None
    burst_sweep: list[dict[str, Any]] = field(default_factory=list)
    flood_threshold_pps: int | None = None
    summary_advice: str = ""


def _anonymize_ip(ip_str: str, salt: str) -> str:
    """Hash public IP so reports can be safely shared in open-source datasets."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return "invalid"
    if addr.is_private or addr.is_loopback or addr.is_link_local:
        return f"private_v{addr.version}"
    digest = hashlib.sha256(f"{salt}:{ip_str}".encode("utf-8")).hexdigest()[:10]
    if addr.version == 4:
        return f"anon_v4_{digest}"
    return f"anon_v6_{digest}"


def _build_stun_request() -> tuple[bytes, bytes]:
    tx_id = secrets.token_bytes(12)
    header = struct.pack("!HHI12s", STUN_BINDING_REQUEST, 0, STUN_MAGIC_COOKIE, tx_id)
    return header, tx_id


def _parse_stun_response(data: bytes, expected_tx_id: bytes) -> tuple[str, int] | None:
    if len(data) < 20:
        return None
    msg_type, msg_len, cookie, tx_id = struct.unpack("!HHI12s", data[:20])
    if msg_type != STUN_BINDING_RESPONSE or cookie != STUN_MAGIC_COOKIE or tx_id != expected_tx_id:
        return None
    if 20 + msg_len > len(data):
        return None

    offset = 20
    end = 20 + msg_len
    fallback_mapped: tuple[str, int] | None = None

    while offset + 4 <= end:
        attr_type, attr_len = struct.unpack("!HH", data[offset : offset + 4])
        val_start = offset + 4
        val_end = val_start + attr_len
        if val_end > end:
            break
        val = data[val_start:val_end]

        if attr_type == ATTR_XOR_MAPPED_ADDRESS and len(val) >= 8:
            family = val[1]
            xport = struct.unpack("!H", val[2:4])[0]
            port = xport ^ (STUN_MAGIC_COOKIE >> 16)
            if family == 0x01 and len(val) >= 8:
                cookie_bytes = struct.pack("!I", STUN_MAGIC_COOKIE)
                ip_bytes = bytes(b ^ c for b, c in zip(val[4:8], cookie_bytes))
                return socket.inet_ntop(socket.AF_INET, ip_bytes), port
            if family == 0x02 and len(val) >= 20:
                mask = struct.pack("!I", STUN_MAGIC_COOKIE) + expected_tx_id
                ip_bytes = bytes(b ^ m for b, m in zip(val[4:20], mask))
                return socket.inet_ntop(socket.AF_INET6, ip_bytes), port

        elif attr_type == ATTR_MAPPED_ADDRESS and len(val) >= 8:
            family = val[1]
            port = struct.unpack("!H", val[2:4])[0]
            if family == 0x01 and len(val) >= 8:
                fallback_mapped = (socket.inet_ntop(socket.AF_INET, val[4:8]), port)
            elif family == 0x02 and len(val) >= 20:
                fallback_mapped = (socket.inet_ntop(socket.AF_INET6, val[4:20]), port)

        padded = (attr_len + 3) & ~3
        offset = val_start + padded

    return fallback_mapped


def _resolve_servers(
    servers: list[tuple[str, int]], family: int
) -> list[tuple[str, str, int]]:
    resolved: list[tuple[str, str, int]] = []
    seen_ips: set[str] = set()
    for host, port in servers:
        try:
            infos = socket.getaddrinfo(host, port, family, socket.SOCK_DGRAM)
            for info in infos:
                ip = info[4][0]
                if ip not in seen_ips:
                    seen_ips.add(ip)
                    resolved.append((host, ip, port))
                    break
        except OSError as exc:
            logger.debug("DNS resolution failed for %s (%s): %s", host, family, exc)
    return resolved


def stun_query_on_socket(
    sock: socket.socket,
    server_host: str,
    server_ip: str,
    server_port: int,
    timeout: float = 2.0,
    retries: int = 2,
) -> StunSample | None:
    family_str = "ipv6" if sock.family == socket.AF_INET6 else "ipv4"
    sock.settimeout(timeout)

    for _ in range(retries):
        req, tx_id = _build_stun_request()
        t0 = time.perf_counter()
        try:
            sock.sendto(req, (server_ip, server_port))
            deadline = t0 + timeout
            while time.perf_counter() < deadline:
                remaining = max(0.05, deadline - time.perf_counter())
                sock.settimeout(remaining)
                try:
                    data, _addr = sock.recvfrom(2048)
                except ConnectionResetError as exc:
                    # Windows UDP WinError 10054 on stale ICMP Port Unreachable
                    logger.debug("Ignoring Windows UDP ICMP reset: %s", exc)
                    continue
                parsed = _parse_stun_response(data, tx_id)
                if parsed is not None:
                    rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                    local_port = sock.getsockname()[1]
                    return StunSample(
                        server_host=server_host,
                        server_ip=server_ip,
                        server_port=server_port,
                        local_port=local_port,
                        ext_ip=parsed[0],
                        ext_port=parsed[1],
                        rtt_ms=rtt_ms,
                        family=family_str,
                    )
        except (socket.timeout, OSError) as exc:
            logger.debug("STUN query to %s:%d failed: %s", server_ip, server_port, exc)
    return None


def inspect_local_network() -> tuple[str, bool]:
    """Classify local IPv4 address type and detect globally routable IPv6."""
    local_v4_type = "unavailable"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("198.51.100.1", 80))
            ip_str = s.getsockname()[0]
            addr = ipaddress.IPv4Address(ip_str)
            cgnat_net = ipaddress.IPv4Network("100.64.0.0/10")
            if addr in cgnat_net:
                local_v4_type = "cgnat_100_64"
            elif addr.is_private:
                local_v4_type = "rfc1918_private"
            elif addr.is_global:
                local_v4_type = "public_global"
            else:
                local_v4_type = "other"
    except OSError as exc:
        logger.debug("Local IPv4 probe failed: %s", exc)

    has_global_v6 = False
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET6):
            raw_ip = info[4][0].split("%")[0]
            addr6 = ipaddress.IPv6Address(raw_ip)
            if addr6.is_global and not addr6.is_private:
                has_global_v6 = True
                break
    except OSError as exc:
        logger.debug("Local IPv6 enumeration failed: %s", exc)

    if not has_global_v6:
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s6:
                s6.connect(("2606:4700:4700::1111", 80))
                raw_ip = s6.getsockname()[0].split("%")[0]
                addr6 = ipaddress.IPv6Address(raw_ip)
                if addr6.is_global and not addr6.is_private:
                    has_global_v6 = True
        except OSError as exc:
            logger.debug("Outbound IPv6 route probe unavailable: %s", exc)

    return local_v4_type, has_global_v6


def test_ipv6_stun() -> tuple[bool, bool | None]:
    servers = _resolve_servers(DEFAULT_STUN_IPV6_SERVERS, socket.AF_INET6)
    if not servers:
        return False, None
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
            for host, ip, port in servers:
                sample = stun_query_on_socket(sock, host, ip, port, timeout=2.0, retries=1)
                if sample is not None:
                    return True, (sample.ext_port == sample.local_port)
    except OSError as exc:
        logger.debug("IPv6 STUN socket error: %s", exc)
    return False, None


def test_mapping_behavior(
    resolved_v4: list[tuple[str, str, int]]
) -> tuple[str, list[StunSample]]:
    """
    Send STUN Binding Requests from ONE local UDP socket to multiple distinct
    STUN server IPs to distinguish EIM (Cone) from EDM (Symmetric) NAT.
    """
    samples: list[StunSample] = []
    if len(resolved_v4) < 2:
        return "INSUFFICIENT_SERVERS", samples

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("", 0))
        for host, ip, port in resolved_v4[:4]:
            sample = stun_query_on_socket(sock, host, ip, port, timeout=2.0, retries=2)
            if sample is not None:
                samples.append(sample)

    if len(samples) < 2:
        return "STUN_BLOCKED_OR_OFFLINE", samples

    ext_ips = {s.ext_ip for s in samples}
    ext_ports = {s.ext_port for s in samples}

    if len(ext_ips) > 1:
        return "MULTI_IP_CGNAT", samples
    if len(ext_ports) == 1:
        return "ENDPOINT_INDEPENDENT_CONE", samples
    return "ENDPOINT_DEPENDENT_SYMMETRIC", samples


def _signed_port_delta(p_prev: int, p_next: int) -> int:
    diff = (p_next - p_prev) % 65536
    if diff > 32768:
        diff -= 65536
    return diff


def analyze_port_allocation(
    resolved_v4: list[tuple[str, str, int]],
    mapping_behavior: str,
    num_probes: int = 12,
    pace_ms: float = 80.0,
) -> tuple[PatternAnalysis | None, list[StunSample]]:
    """
    Open N sequential ephemeral sockets and measure external port allocation structure:
    Port Preservation, Linear Stride, Port Block Allocation (PBA), or Random.
    """
    if not resolved_v4:
        return None, []

    host, ip, port = resolved_v4[0]
    samples: list[StunSample] = []

    for i in range(num_probes):
        if i > 0 and pace_ms > 0:
            time.sleep(pace_ms / 1000.0)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.bind(("", 0))
                sample = stun_query_on_socket(sock, host, ip, port, timeout=2.0, retries=1)
                if sample is not None:
                    samples.append(sample)
        except OSError as exc:
            logger.debug("Sequential STUN probe %d failed: %s", i, exc)

    if len(samples) < 4:
        return None, samples

    ports = [s.ext_port for s in samples]
    ext_ips = {s.ext_ip for s in samples}
    preserved = sum(1 for s in samples if s.ext_port == s.local_port)
    preserved_ratio = round(preserved / len(samples), 3)

    deltas = [_signed_port_delta(ports[i], ports[i + 1]) for i in range(len(ports) - 1)]
    abs_deltas = [abs(d) for d in deltas]
    median_abs_delta = round(float(statistics.median(abs_deltas)), 2)

    # Check dominant stride (exact or +/- 1 jitter under mild shared load)
    delta_counts = Counter(deltas)
    top_delta, _top_count = delta_counts.most_common(1)[0]
    near_top = sum(1 for d in deltas if abs(d - top_delta) <= 1 and abs(top_delta) <= 32)
    stride_consistency = round(near_top / len(deltas), 3)
    dominant_stride = top_delta if stride_consistency >= 0.6 else None

    # Normalized Shannon entropy over observed deltas
    total_d = len(deltas)
    entropy = 0.0
    for count in delta_counts.values():
        p = count / total_d
        entropy -= p * math.log2(p)
    max_entropy = math.log2(total_d) if total_d > 1 else 1.0
    norm_entropy = round(entropy / max_entropy, 3) if max_entropy > 0 else 0.0

    # Port Block Allocation (PBA) detection:
    # Check if all ports fall inside a single aligned block of size 256..4096
    port_span = max(ports) - min(ports)
    pba_detected = False
    pba_block_size: int | None = None
    if mapping_behavior != "ENDPOINT_INDEPENDENT_CONE" and preserved_ratio < 0.8:
        for block_size in (256, 512, 1024, 2048, 4096):
            blocks = {p // block_size for p in ports}
            if len(blocks) == 1:
                pba_detected = True
                pba_block_size = block_size
                break

    # Classify & recommend PRASP strategy
    if mapping_behavior == "ENDPOINT_INDEPENDENT_CONE":
        classification = "EIM_CONE_PORT_PRESERVING" if preserved_ratio >= 0.8 else "EIM_CONE"
        strategy = "DIRECT_UDP_PUNCH"
    elif dominant_stride is not None:
        classification = f"EDM_SEQUENTIAL_STRIDE({dominant_stride:+d})"
        strategy = "STRIDE_PREDICTIVE_PUNCH"
    elif pba_detected and pba_block_size is not None and pba_block_size <= 2048:
        classification = f"EDM_CGNAT_PBA_BLOCK({pba_block_size})"
        strategy = "PBA_WINDOW_ADAPTIVE_SPRAY"
    elif median_abs_delta <= 64 and port_span <= 2048:
        classification = "EDM_LOW_DRIFT_SHARED_NAT"
        strategy = "NARROW_WINDOW_ADAPTIVE_SPRAY"
    else:
        classification = "EDM_HIGH_ENTROPY_RANDOM"
        strategy = "BIRTHDAY_ADAPTIVE_SPRAY_OR_IPV6"

    analysis = PatternAnalysis(
        sample_count=len(samples),
        unique_ext_ips=len(ext_ips),
        port_preserved_ratio=preserved_ratio,
        min_port=min(ports),
        max_port=max(ports),
        port_span=port_span,
        deltas=deltas,
        median_abs_delta=median_abs_delta,
        stride_consistency=stride_consistency,
        dominant_stride=dominant_stride,
        pba_detected=pba_detected,
        pba_estimated_block_size=pba_block_size,
        normalized_delta_entropy=norm_entropy,
        classification=classification,
        recommended_strategy=strategy,
    )
    return analysis, samples


def run_echo_server(bind_host: str, port: int) -> None:
    """
    Minimal stateless UDP echo responder for ethical router flood-limit measurement.
    Only echoes packets starting with ECHO_MAGIC (no amplification: reply == request size).
    """
    family = socket.AF_INET6 if ":" in bind_host else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.bind((bind_host, port))
        print(f"[nat_probe echo-server] Listening on {bind_host or '*'}:{port} (Ctrl+C to stop)")
        while True:
            try:
                data, addr = sock.recvfrom(128)
                if len(data) == 20 and data[:8] == ECHO_MAGIC:
                    sock.sendto(data, addr)
            except ConnectionResetError as exc:
                logger.debug("Echo server ignoring ICMP reset: %s", exc)
            except KeyboardInterrupt:
                print("\n[nat_probe echo-server] Stopped.")
                return
            except OSError as exc:
                logger.debug("Echo server socket error: %s", exc)


def run_burst_sweep(
    target_host: str,
    target_port: int,
    rates_pps: list[int],
    packets_per_step: int = 80,
    cooldown_s: float = 1.5,
) -> tuple[list[BurstStepResult], int | None]:
    """
    Ethically measure router/CGNAT UDP packet-rate limits against a user-controlled
    echo server by stepping from low pps to higher pps and watching loss + RTT inflation.
    """
    infos = socket.getaddrinfo(target_host, target_port, 0, socket.SOCK_DGRAM)
    family, _, _, _, sockaddr = infos[0]
    results: list[BurstStepResult] = []
    threshold_pps: int | None = None

    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.setblocking(False)
        for pps in rates_pps:
            interval = 1.0 / max(1, pps)
            sent_times: dict[int, float] = {}
            rtts_ms: list[float] = []
            run_nonce = secrets.token_bytes(4)

            start = time.perf_counter()
            for seq in range(packets_per_step):
                target_t = start + seq * interval
                while True:
                    now = time.perf_counter()
                    if now >= target_t:
                        break
                    # Drain any arrived replies while pacing
                    _drain_echo_replies(sock, run_nonce, sent_times, rtts_ms)
                    sleep_s = min(0.002, target_t - now)
                    if sleep_s > 0.0005:
                        time.sleep(sleep_s)

                pkt = ECHO_MAGIC + run_nonce + struct.pack("!IQ", seq, 0)[:8]
                sent_times[seq] = time.perf_counter()
                try:
                    sock.sendto(pkt, sockaddr)
                except OSError as exc:
                    logger.debug("Burst send error at %d pps: %s", pps, exc)

            # Drain tail replies for 400 ms
            tail_deadline = time.perf_counter() + 0.4
            while time.perf_counter() < tail_deadline:
                _drain_echo_replies(sock, run_nonce, sent_times, rtts_ms)
                time.sleep(0.005)

            elapsed = round(time.perf_counter() - start, 3)
            received = len(rtts_ms)
            loss_ratio = round(1.0 - (received / packets_per_step), 3)
            med_rtt = round(float(statistics.median(rtts_ms)), 2) if rtts_ms else None
            p95_rtt = (
                round(sorted(rtts_ms)[int(0.95 * (len(rtts_ms) - 1))], 2)
                if rtts_ms
                else None
            )

            results.append(
                BurstStepResult(
                    target_pps=pps,
                    sent=packets_per_step,
                    received=received,
                    loss_ratio=loss_ratio,
                    median_rtt_ms=med_rtt,
                    p95_rtt_ms=p95_rtt,
                    elapsed_s=elapsed,
                )
            )
            if threshold_pps is None and loss_ratio >= 0.15:
                threshold_pps = pps
            time.sleep(cooldown_s)

    return results, threshold_pps


def _drain_echo_replies(
    sock: socket.socket,
    run_nonce: bytes,
    sent_times: dict[int, float],
    rtts_ms: list[float],
) -> None:
    while True:
        try:
            data, _addr = sock.recvfrom(128)
        except (BlockingIOError, ConnectionResetError):
            return
        except OSError as exc:
            logger.debug("Burst recv error: %s", exc)
            return
        if len(data) == 20 and data[:8] == ECHO_MAGIC and data[8:12] == run_nonce:
            seq = struct.unpack("!I", data[12:16])[0]
            t_sent = sent_times.pop(seq, None)
            if t_sent is not None:
                rtts_ms.append((time.perf_counter() - t_sent) * 1000.0)


def _build_advice(report: ProbeReport, pattern: PatternAnalysis | None) -> str:
    if report.ipv6_stun_reachable:
        return (
            "Global IPv6 UDP/STUN works! Direct IPv6 TCP/UDP can bypass IPv4 CGNAT completely "
            "if your peer also has IPv6."
        )
    if report.mapping_behavior == "ENDPOINT_INDEPENDENT_CONE":
        return (
            "Cone NAT detected (Endpoint-Independent). Standard UDP hole punching succeeds "
            "directly against other Cone NATs and enables PRASP punching against a 4G/5G peer."
        )
    if pattern and pattern.pba_detected:
        return (
            f"Symmetric CGNAT with Port Block Allocation (~{pattern.pba_estimated_block_size} ports). "
            "PRASP window-targeted spraying can punch directly to any Cone NAT peer with minimal packets."
        )
    if pattern and pattern.dominant_stride is not None:
        return (
            f"Predictable Sequential NAT (stride {pattern.dominant_stride:+d}). "
            "PRASP stride prediction can punch directly with <20 probe packets."
        )
    return (
        "High-entropy Symmetric CGNAT without IPv6. Can still punch directly to a Cone NAT peer "
        "via PRASP birthday spraying; requires IPv6 or optional --relay only if BOTH peers share this tier."
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="P2P Zero-Trust Research Harness: NAT/CGNAT & Flood-Guard Profiler"
    )
    parser.add_argument(
        "--isp-label",
        default="unspecified",
        help="Optional label for your dataset (e.g., STC-5G, Fiber-Home, Mobily-4G)",
    )
    parser.add_argument(
        "--probes",
        type=int,
        default=12,
        help="Number of sequential STUN probes for port-pattern analysis (default: 12)",
    )
    parser.add_argument(
        "--out",
        type=str,
        default="",
        help="Optional path to save anonymized JSON report (e.g., research/results_stc.json)",
    )
    parser.add_argument(
        "--echo-server",
        action="store_true",
        help="Run a tiny stateless UDP echo server for ethical burst-rate measurements",
    )
    parser.add_argument(
        "--bind",
        default="",
        help="Bind host for --echo-server (default: empty string for all interfaces)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=34780,
        help="UDP port for --echo-server (default: 34780)",
    )
    parser.add_argument(
        "--echo-target",
        default="",
        help="Optional host:port of your own --echo-server to measure router UDP burst limits",
    )
    parser.add_argument("--verbose", action="store_true", help="Enable debug logging")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s: %(message)s",
    )

    if args.echo_server:
        run_echo_server(args.bind, args.port)
        return 0

    anon_salt = secrets.token_hex(8)
    report = ProbeReport(
        timestamp_utc=datetime.now(timezone.utc).isoformat(),
        isp_label=args.isp_label,
        os_platform=f"{platform.system()} {platform.release()}",
        python_version=platform.python_version(),
    )

    print("=== P2P-LAN Research Harness: NAT / CGNAT Profiler ===")
    print(f"ISP Label : {args.isp_label}")

    print("[1/4] Checking local IPv4 & global IPv6 interfaces...")
    report.local_ipv4_type, report.global_ipv6_present = inspect_local_network()
    report.ipv6_stun_reachable, report.ipv6_ext_port_preserved = test_ipv6_stun()
    print(
        f"      Local IPv4: {report.local_ipv4_type} | "
        f"Global IPv6: {report.global_ipv6_present} | "
        f"IPv6 STUN OK: {report.ipv6_stun_reachable}"
    )

    print("[2/4] Probing RFC 5780 NAT mapping behavior across distinct STUN servers...")
    resolved_v4 = _resolve_servers(DEFAULT_STUN_SERVERS, socket.AF_INET)
    mapping_behavior, eim_samples = test_mapping_behavior(resolved_v4)
    report.mapping_behavior = mapping_behavior
    report.eim_samples = [
        {
            "server": s.server_host,
            "local_port": s.local_port,
            "ext_ip_anon": _anonymize_ip(s.ext_ip, anon_salt),
            "ext_port": s.ext_port,
            "rtt_ms": s.rtt_ms,
        }
        for s in eim_samples
    ]
    print(f"      Mapping Behavior: {mapping_behavior} ({len(eim_samples)} STUN replies)")

    print(f"[3/4] Measuring port allocation structure ({args.probes} sequential sockets)...")
    pattern, _seq_samples = analyze_port_allocation(
        resolved_v4, mapping_behavior, num_probes=max(4, min(args.probes, 24))
    )
    if pattern is not None:
        report.port_pattern = asdict(pattern)
        print(
            f"      Classification  : {pattern.classification}\n"
            f"      Port Span       : {pattern.min_port}..{pattern.max_port} "
            f"(span={pattern.port_span}, preserved={pattern.port_preserved_ratio:.0%})\n"
            f"      Deltas          : {pattern.deltas}\n"
            f"      PBA Block       : {pattern.pba_detected} "
            f"(size={pattern.pba_estimated_block_size}) | "
            f"Entropy={pattern.normalized_delta_entropy}\n"
            f"      PRASP Strategy  : {pattern.recommended_strategy}"
        )
    else:
        print("      Could not collect enough STUN samples (UDP blocked or offline).")

    if args.echo_target:
        host_part, _, port_part = args.echo_target.rpartition(":")
        host_part = host_part.strip("[]")
        if host_part and port_part.isdigit():
            print(f"[4/4] Running ethical UDP burst sweep against {args.echo_target}...")
            rates = [25, 50, 100, 200, 400, 800]
            sweep, thresh = run_burst_sweep(host_part, int(port_part), rates)
            report.burst_sweep = [asdict(step) for step in sweep]
            report.flood_threshold_pps = thresh
            for step in sweep:
                print(
                    f"      {step.target_pps:4d} pps -> loss={step.loss_ratio:5.1%} "
                    f"med_rtt={step.median_rtt_ms} ms p95={step.p95_rtt_ms} ms"
                )
            print(f"      Estimated Flood-Guard Onset: {thresh or '>800'} pps")
        else:
            print("[4/4] Invalid --echo-target format (use host:port).")
    else:
        print("[4/4] Burst sweep skipped (pass --echo-target host:port to test router flood limits).")

    report.summary_advice = _build_advice(report, pattern)
    print(f"\nDiagnosis: {report.summary_advice}")

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(asdict(report), indent=2), encoding="utf-8")
        print(f"Saved anonymized research report -> {out_path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())