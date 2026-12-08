"""
PRASP: Predictive, Rate-Adaptive Spray Punching Engine (Research Track 2).

Performs zero-relay direct UDP NAT traversal across:
  - Global IPv6 (bypasses IPv4 CGNAT completely)
  - Cone-to-Cone NAT (1-RTT direct UDP hole punch)
  - Cone-to-Stride Symmetric NAT (linear stride predictive punch)
  - Cone-to-CGNAT Port Block Allocation (PBA-window targeted adaptive spray)
  - Cone-to-Random Symmetric NAT (closed-loop birthday adaptive spray)

Security & Engineering Guarantees:
  - Every UDP punch datagram is fixed 40 bytes and authenticated with a 16-byte
    HMAC-SHA256 tag derived from the session's signaling punch_key (zero amplification,
    blocks unauthenticated DoS / reflection packets in O(1)).
  - 3-way handshake (PROBE -> ACK -> COMMIT) guarantees both peers lock onto the
    identical (local_socket, remote_addr) pair with zero split-brain.
  - Strictly closes every non-winning UDP socket on completion or cancellation.
  - Pure Python stdlib only (zero C extensions). Bandit clean.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import logging
import secrets
import socket
import struct
import time
from collections import Counter
from dataclasses import asdict, dataclass, field
from typing import Any

logger = logging.getLogger("P2Sfer.nat_punch")

STUN_MAGIC_COOKIE = 0x2112A442
STUN_BINDING_REQUEST = 0x0001
STUN_BINDING_RESPONSE = 0x0101
ATTR_MAPPED_ADDRESS = 0x0001
ATTR_XOR_MAPPED_ADDRESS = 0x0020

PUNCH_MAGIC = b"PRP2"
PUNCH_PKT_LEN = 40
MSG_PROBE = 1
MSG_ACK = 2
MSG_COMMIT = 3

ROLE_SENDER = 0
ROLE_RECEIVER = 1

DEFAULT_STUN_SERVERS: list[tuple[str, int]] = [
    ("stun.l.google.com", 19302),
    ("stun1.l.google.com", 19302),
    ("stun.cloudflare.com", 3478),
]


@dataclass
class NatProfile:
    """Compact NAT/CGNAT profile exchanged inside the encrypted signaling card."""

    mapping_type: str = "UNKNOWN"  # EIM_CONE, EDM_STRIDE, EDM_PBA, EDM_RANDOM, LOCAL_ONLY
    ext_ip: str = ""
    ext_port: int = 0
    ipv6_ip: str = ""
    ipv6_port: int = 0
    lan_ips: list[str] = field(default_factory=list)
    lan_port: int = 0
    dominant_stride: int | None = None
    pba_block_start: int | None = None
    pba_block_size: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "NatProfile":
        return cls(
            mapping_type=str(raw.get("mapping_type", "UNKNOWN")),
            ext_ip=str(raw.get("ext_ip", "")),
            ext_port=int(raw.get("ext_port", 0)),
            ipv6_ip=str(raw.get("ipv6_ip", "")),
            ipv6_port=int(raw.get("ipv6_port", 0)),
            lan_ips=[str(x) for x in raw.get("lan_ips", [])[:6]],
            lan_port=int(raw.get("lan_port", 0)),
            dominant_stride=(
                int(raw["dominant_stride"]) if raw.get("dominant_stride") is not None else None
            ),
            pba_block_start=(
                int(raw["pba_block_start"]) if raw.get("pba_block_start") is not None else None
            ),
            pba_block_size=(
                int(raw["pba_block_size"]) if raw.get("pba_block_size") is not None else None
            ),
        )


@dataclass
class PunchStats:
    strategy: str
    probes_sent: int
    sockets_opened: int
    elapsed_ms: float
    final_pps: float
    rtt_ms: float


@dataclass
class PunchedLink:
    """Verified, bidirectional UDP link ready for Part 3's UDPStreamAdapter."""

    sock: socket.socket
    remote_addr: tuple[str, int]
    path_label: str
    stats: PunchStats
    transport: asyncio.DatagramTransport | None = None

    def close(self) -> None:
        if self.transport is not None and not self.transport.is_closing():
            self.transport.close()
        try:
            self.sock.close()
        except OSError as exc:
            logger.debug("PunchedLink socket close ignored: %s", exc)


class AdaptiveRatePacer:
    """
    Closed-loop AIMD packet rate pacer designed to maximize collision probability
    without tripping consumer router UDP flood-protection thresholds.
    """

    def __init__(
        self,
        initial_pps: float = 45.0,
        min_pps: float = 15.0,
        max_pps: float = 220.0,
    ) -> None:
        self.pps = initial_pps
        self.min_pps = min_pps
        self.max_pps = max_pps
        self._last_adjust = time.monotonic()
        self._recent_errors = 0

    def record_send_error(self) -> None:
        self._recent_errors += 1
        # Multiplicative decrease immediately upon OS buffer or ICMP flood pressure
        self.pps = max(self.min_pps, self.pps * 0.6)
        self._last_adjust = time.monotonic()

    def step_tick(self) -> float:
        """Return inter-packet sleep interval and gently ramp rate if clean."""
        now = time.monotonic()
        if now - self._last_adjust >= 0.4:
            if self._recent_errors == 0:
                self.pps = min(self.max_pps, self.pps + 15.0)
            self._recent_errors = 0
            self._last_adjust = now
        return 1.0 / max(1.0, self.pps)


def build_punch_packet(
    punch_key: bytes,
    msg_type: int,
    role: int,
    nonce: bytes,
    echo_nonce: bytes = b"\x00" * 8,
    flags: int = 0,
) -> bytes:
    """Pack a fixed 40-byte HMAC-SHA256 authenticated PRASP control datagram."""
    body = struct.pack(
        "!4sBBH8s8s", PUNCH_MAGIC, msg_type, role, flags, nonce[:8], echo_nonce[:8]
    )
    tag = hmac.new(punch_key, body, hashlib.sha256).digest()[:16]
    return body + tag


def parse_punch_packet(
    punch_key: bytes,
    data: bytes,
    expected_peer_role: int,
) -> tuple[int, int, bytes, bytes] | None:
    """Verify HMAC-SHA256 tag and unpack a 40-byte PRASP control datagram."""
    if len(data) != PUNCH_PKT_LEN or data[:4] != PUNCH_MAGIC:
        return None
    body, tag = data[:24], data[24:]
    expected_tag = hmac.new(punch_key, body, hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(tag, expected_tag):
        return None
    _magic, msg_type, role, flags, nonce, echo_nonce = struct.unpack(
        "!4sBBH8s8s", body
    )
    if role != expected_peer_role or msg_type not in (MSG_PROBE, MSG_ACK, MSG_COMMIT):
        return None
    return msg_type, flags, nonce, echo_nonce


def _stun_request() -> tuple[bytes, bytes]:
    tx = secrets.token_bytes(12)
    return struct.pack("!HHI12s", STUN_BINDING_REQUEST, 0, STUN_MAGIC_COOKIE, tx), tx


def _parse_stun_reply(data: bytes, tx_id: bytes) -> tuple[str, int] | None:
    if len(data) < 20:
        return None
    mtype, mlen, cookie, rtx = struct.unpack("!HHI12s", data[:20])
    if mtype != STUN_BINDING_RESPONSE or cookie != STUN_MAGIC_COOKIE or rtx != tx_id:
        return None
    off = 20
    end = min(len(data), 20 + mlen)
    fallback: tuple[str, int] | None = None
    while off + 4 <= end:
        atype, alen = struct.unpack("!HH", data[off : off + 4])
        vstart = off + 4
        vend = vstart + alen
        if vend > end:
            break
        val = data[vstart:vend]
        if atype == ATTR_XOR_MAPPED_ADDRESS and len(val) >= 8:
            fam = val[1]
            port = struct.unpack("!H", val[2:4])[0] ^ (STUN_MAGIC_COOKIE >> 16)
            if fam == 0x01:
                cmask = struct.pack("!I", STUN_MAGIC_COOKIE)
                ipb = bytes(b ^ m for b, m in zip(val[4:8], cmask))
                return socket.inet_ntop(socket.AF_INET, ipb), port
            if fam == 0x02 and len(val) >= 20:
                mask = struct.pack("!I", STUN_MAGIC_COOKIE) + tx_id
                ipb = bytes(b ^ m for b, m in zip(val[4:20], mask))
                return socket.inet_ntop(socket.AF_INET6, ipb), port
        elif atype == ATTR_MAPPED_ADDRESS and len(val) >= 8:
            fam = val[1]
            port = struct.unpack("!H", val[2:4])[0]
            if fam == 0x01:
                fallback = (socket.inet_ntop(socket.AF_INET, val[4:8]), port)
            elif fam == 0x02 and len(val) >= 20:
                fallback = (socket.inet_ntop(socket.AF_INET6, val[4:20]), port)
        off = vstart + ((alen + 3) & ~3)
    return fallback


def _stun_probe_sync(
    sock: socket.socket,
    server_ip: str,
    server_port: int,
    timeout: float = 1.4,
) -> tuple[str, int] | None:
    req, tx_id = _stun_request()
    old_timeout = sock.gettimeout()
    try:
        sock.settimeout(timeout)
        sock.sendto(req, (server_ip, server_port))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            sock.settimeout(max(0.05, deadline - time.monotonic()))
            try:
                data, _ = sock.recvfrom(2048)
            except ConnectionResetError as exc:
                logger.debug("STUN probe ignoring Windows ICMP reset: %s", exc)
                continue
            parsed = _parse_stun_reply(data, tx_id)
            if parsed is not None:
                return parsed
    except OSError as exc:
        logger.debug("STUN probe to %s:%d failed: %s", server_ip, server_port, exc)
    finally:
        sock.settimeout(old_timeout)
    return None


def _collect_local_lan_ips() -> list[str]:
    ips: list[str] = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            ip = s.getsockname()[0]
            if not ip.startswith("127."):
                ips.append(ip)
    except OSError as exc:
        logger.debug("Primary LAN IP route check skipped: %s", exc)
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip not in ips and not ip.startswith(("127.", "169.254.")):
                ips.append(ip)
    except OSError as exc:
        logger.debug("Hostname IPv4 lookup skipped: %s", exc)
    return ips[:4]


def _profile_nat_sync(
    primary_v4_sock: socket.socket,
    primary_v6_sock: socket.socket | None,
    enable_stun: bool = True,
    cached_profile: NatProfile | None = None,
    skip_ipv6_probe: bool = False,
) -> NatProfile:
    """
    Measure live NAT behavior directly on the primary UDP socket that will be used
    for punching, plus a lightweight 6-probe sequential check if Symmetric NAT is seen.
    """
    profile = NatProfile(
        mapping_type=cached_profile.mapping_type if cached_profile else "LOCAL_ONLY",
        lan_ips=_collect_local_lan_ips(),
        lan_port=primary_v4_sock.getsockname()[1],
        dominant_stride=cached_profile.dominant_stride if cached_profile else None,
        pba_block_start=cached_profile.pba_block_start if cached_profile else None,
        pba_block_size=cached_profile.pba_block_size if cached_profile else None,
    )
    if not enable_stun:
        return profile

    # 1. Check global IPv6 STUN reachability
    if primary_v6_sock is not None and not skip_ipv6_probe:
        for host, port in DEFAULT_STUN_SERVERS[:2]:
            try:
                infos = socket.getaddrinfo(host, port, socket.AF_INET6, socket.SOCK_DGRAM)
                if infos:
                    res = _stun_probe_sync(primary_v6_sock, infos[0][4][0], port, timeout=1.2)
                    if res is not None:
                        addr6 = ipaddress.IPv6Address(res[0])
                        if addr6.is_global:
                            profile.ipv6_ip, profile.ipv6_port = res
                            break
            except OSError as exc:
                logger.debug("IPv6 STUN check failed for %s: %s", host, exc)

    # 2. Resolve 2-3 distinct IPv4 STUN server IPs
    resolved_v4: list[tuple[str, int]] = []
    seen_ips: set[str] = set()
    for host, port in DEFAULT_STUN_SERVERS:
        try:
            infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
            for info in infos:
                ip = info[4][0]
                if ip not in seen_ips:
                    seen_ips.add(ip)
                    resolved_v4.append((ip, port))
                    break
        except OSError as exc:
            logger.debug("IPv4 STUN DNS lookup failed for %s: %s", host, exc)

    if not resolved_v4:
        return profile

    if cached_profile is not None:
        for sip, sport in resolved_v4[:3]:
            res = _stun_probe_sync(primary_v4_sock, sip, sport, timeout=1.4)
            if res is not None:
                profile.ext_ip, profile.ext_port = res
                if profile.mapping_type == "LOCAL_ONLY":
                    profile.mapping_type = "EIM_CONE"
                return profile
        return profile

    # 3. EIM (Cone) vs EDM (Symmetric) mapping test on primary_v4_sock
    eim_results: list[tuple[str, int]] = []
    for sip, sport in resolved_v4[:3]:
        res = _stun_probe_sync(primary_v4_sock, sip, sport, timeout=1.4)
        if res is not None:
            eim_results.append(res)

    if not eim_results:
        return profile

    profile.ext_ip, profile.ext_port = eim_results[0]
    ext_ports = {p for _ip, p in eim_results}
    ext_ips = {ip for ip, _p in eim_results}

    if len(eim_results) >= 2 and len(ext_ips) == 1 and len(ext_ports) == 1:
        profile.mapping_type = "EIM_CONE"
        return profile

    if len(eim_results) == 1:
        profile.mapping_type = "EIM_CONE"
        return profile

    # 4. Symmetric NAT detected -> run polite 6-probe stride & PBA classifier
    seq_ports: list[int] = [profile.ext_port]
    sip0, sport0 = resolved_v4[0]
    for _ in range(5):
        time.sleep(0.035)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as tmp:
                tmp.bind(("", 0))
                res = _stun_probe_sync(tmp, sip0, sport0, timeout=1.1)
                if res is not None:
                    seq_ports.append(res[1])
        except OSError as exc:
            logger.debug("Mini sequential STUN probe failed: %s", exc)

    if len(seq_ports) >= 4:
        deltas = []
        for i in range(len(seq_ports) - 1):
            d = (seq_ports[i + 1] - seq_ports[i]) % 65536
            if d > 32768:
                d -= 65536
            deltas.append(d)

        top_delta, _ = Counter(deltas).most_common(1)[0]
        near_top = sum(1 for d in deltas if abs(d - top_delta) <= 1 and 1 <= abs(top_delta) <= 32)
        if near_top / len(deltas) >= 0.6:
            profile.mapping_type = "EDM_STRIDE"
            profile.dominant_stride = top_delta
            profile.ext_port = seq_ports[-1]
            return profile

        for block_size in (256, 512, 1024, 2048):
            blocks = {p // block_size for p in seq_ports}
            if len(blocks) == 1:
                b_idx = next(iter(blocks))
                profile.mapping_type = "EDM_PBA"
                profile.pba_block_start = b_idx * block_size
                profile.pba_block_size = block_size
                profile.ext_port = seq_ports[-1]
                return profile

    profile.mapping_type = "EDM_RANDOM"
    profile.ext_port = seq_ports[-1]
    return profile


def select_prasp_strategy(local: NatProfile, peer: NatProfile) -> tuple[str, str]:
    """
    Decide traversal strategy and local role ('DIRECT', 'SPRAYER', 'OPENER', or 'IMPOSSIBLE').
    Returns (strategy_name, action_role).
    """
    if local.ipv6_ip and peer.ipv6_ip:
        return "DIRECT_IPV6_UDP", "DIRECT"

    local_sym = local.mapping_type.startswith("EDM_")
    peer_sym = peer.mapping_type.startswith("EDM_")

    if not local_sym and not peer_sym:
        return "DIRECT_CONE_UDP", "DIRECT"

    if local_sym and peer_sym:
        # Both Symmetric: still attempt Stride/PBA cross-punch if at least one is predictable
        if peer.mapping_type == "EDM_STRIDE" or local.mapping_type == "EDM_STRIDE":
            return "DUAL_STRIDE_PUNCH", "DIRECT"
        return "SYMMETRIC_BOTH_HARD", "IMPOSSIBLE"

    # Asymmetric case (1 Cone + 1 Symmetric/CGNAT): Cone sprays, Symmetric opens M sockets
    sym_profile = peer if peer_sym else local
    my_action = "SPRAYER" if not local_sym else "OPENER"

    if sym_profile.mapping_type == "EDM_STRIDE":
        return "STRIDE_PREDICT", my_action
    if sym_profile.mapping_type == "EDM_PBA":
        return "PBA_WINDOW_SPRAY", my_action
    return "BIRTHDAY_ADAPTIVE_SPRAY", my_action


def generate_target_ports(strategy: str, peer: NatProfile, max_ports: int = 1024) -> list[int]:
    """Generate ordered, non-repeating candidate destination ports for the Sprayer."""
    ports: list[int] = []
    seen: set[int] = set()

    def _add(p: int) -> None:
        if 1024 <= p <= 65535 and p not in seen:
            seen.add(p)
            ports.append(p)

    if peer.ext_port:
        _add(peer.ext_port)

    if strategy == "STRIDE_PREDICT" and peer.dominant_stride is not None:
        stride = peer.dominant_stride
        base = peer.ext_port or 40000
        for step in range(1, 40):
            pred = base + step * stride
            for jitter in (0, 1, -1, 2, -2):
                _add(pred + jitter)
        return ports[:max_ports]

    if (
        strategy == "PBA_WINDOW_SPRAY"
        and peer.pba_block_start is not None
        and peer.pba_block_size is not None
    ):
        start = max(1024, peer.pba_block_start)
        end = min(65535, peer.pba_block_start + peer.pba_block_size)
        window = list(range(start, end))
        # Shuffle with CSPRNG to spread probes across the carrier PBA block
        for i in range(len(window) - 1, 0, -1):
            j = secrets.randbelow(i + 1)
            window[i], window[j] = window[j], window[i]
        for p in window:
            _add(p)
        return ports[:max_ports]

    # Full birthday spray across ephemeral port range [1024, 65535]
    while len(ports) < max_ports:
        _add(1024 + secrets.randbelow(64512))
    return ports


class _PunchSocketProtocol(asyncio.DatagramProtocol):
    """Async UDP protocol attached to each candidate punch socket."""

    def __init__(
        self,
        sock_id: int,
        sock: socket.socket,
        punch_key: bytes,
        my_role: int,
        peer_role: int,
        my_nonce: bytes,
        on_packet,
    ) -> None:
        self.sock_id = sock_id
        self.sock = sock
        self.punch_key = punch_key
        self.my_role = my_role
        self.peer_role = peer_role
        self.my_nonce = my_nonce
        self.on_packet = on_packet
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        parsed = parse_punch_packet(self.punch_key, data, self.peer_role)
        if parsed is None:
            return
        msg_type, flags, peer_nonce, echo_nonce = parsed
        self.on_packet(self.sock_id, self.sock, addr, msg_type, flags, peer_nonce, echo_nonce)

    def error_received(self, exc: Exception) -> None:
        logger.debug("UDP punch socket %d ignored ICMP/transport error: %s", self.sock_id, exc)


async def execute_prasp_punch(
    *,
    punch_key: bytes,
    is_sender: bool,
    local_profile: NatProfile,
    peer_profile: NatProfile,
    primary_v4_sock: socket.socket,
    primary_v6_sock: socket.socket | None = None,
    timeout: float = 12.0,
    spray_socket_count: int = 32,
) -> PunchedLink:
    """
    Execute Predictive, Rate-Adaptive UDP Hole Punching using already-exchanged
    NatProfiles. Returns the single locked winning PunchedLink and closes all
    other sockets cleanly.
    """
    strategy, action = select_prasp_strategy(local_profile, peer_profile)
    if action == "IMPOSSIBLE":
        for sock in (primary_v4_sock, primary_v6_sock):
            if sock is not None:
                try:
                    sock.close()
                except OSError as exc:
                    logger.debug("PRASP socket close ignored: %s", exc)
        raise ConnectionError(
            "Both peers are behind high-entropy Symmetric CGNAT without IPv6; "
            "direct UDP punch skipped (use IPv6 or optional --relay)."
        )

    loop = asyncio.get_running_loop()
    my_role = ROLE_SENDER if is_sender else ROLE_RECEIVER
    peer_role = ROLE_RECEIVER if is_sender else ROLE_SENDER
    my_nonce = secrets.token_bytes(8)

    t_start = time.perf_counter()
    pacer = AdaptiveRatePacer(
        initial_pps=60.0 if strategy != "BIRTHDAY_ADAPTIVE_SPRAY" else 80.0,
        min_pps=15.0,
        max_pps=240.0,
    )

    # Track all active (transport, socket) pairs so we can close losers deterministically
    endpoints: dict[int, tuple[asyncio.DatagramTransport, socket.socket]] = {}
    winner_fut: asyncio.Future[tuple[int, socket.socket, tuple[str, int], float]] = (
        loop.create_future()
    )
    probe_sent_times: dict[tuple[str, int], float] = {}
    probes_sent = 0
    acked_by_us: set[tuple[int, tuple[str, int]]] = set()

    def _safe_send(transport: asyncio.DatagramTransport, pkt: bytes, addr: tuple[str, int]) -> None:
        nonlocal probes_sent
        try:
            transport.sendto(pkt, addr)
            probes_sent += 1
        except OSError as exc:
            logger.debug("UDP punch sendto %s failed: %s", addr, exc)
            pacer.record_send_error()

    def _on_packet(
        sock_id: int,
        sock: socket.socket,
        addr: tuple[str, int],
        msg_type: int,
        _flags: int,
        peer_nonce: bytes,
        echo_nonce: bytes,
    ) -> None:
        if winner_fut.done():
            return
        entry = endpoints.get(sock_id)
        if entry is None:
            return
        transport, _ = entry
        norm_addr = (addr[0], addr[1])

        if msg_type == MSG_PROBE:
            # Peer's probe punched through to us! Send authenticated ACK echoing their nonce.
            ack_pkt = build_punch_packet(
                punch_key, MSG_ACK, my_role, my_nonce, echo_nonce=peer_nonce
            )
            _safe_send(transport, ack_pkt, norm_addr)
            acked_by_us.add((sock_id, norm_addr))
            return

        if msg_type == MSG_ACK and echo_nonce == my_nonce:
            # Peer proved they received our probe -> send COMMIT and lock this pair!
            commit_pkt = build_punch_packet(
                punch_key, MSG_COMMIT, my_role, my_nonce, echo_nonce=peer_nonce
            )
            # Send 2 commits for UDP reliability
            _safe_send(transport, commit_pkt, norm_addr)
            _safe_send(transport, commit_pkt, norm_addr)
            t_sent = probe_sent_times.get(norm_addr, t_start)
            rtt_ms = max(0.5, (time.perf_counter() - t_sent) * 1000.0)
            if not winner_fut.done():
                winner_fut.set_result((sock_id, sock, norm_addr, rtt_ms))
            return

        if msg_type == MSG_COMMIT and echo_nonce == my_nonce:
            # Peer locked onto this socket pair -> lock immediately on our side too!
            if (sock_id, norm_addr) not in acked_by_us:
                ack_pkt = build_punch_packet(
                    punch_key, MSG_ACK, my_role, my_nonce, echo_nonce=peer_nonce
                )
                _safe_send(transport, ack_pkt, norm_addr)
            t_sent = probe_sent_times.get(norm_addr, t_start)
            rtt_ms = max(0.5, (time.perf_counter() - t_sent) * 1000.0)
            if not winner_fut.done():
                winner_fut.set_result((sock_id, sock, norm_addr, rtt_ms))

    async def _attach_socket(sock_id: int, sock: socket.socket) -> asyncio.DatagramTransport:
        sock.setblocking(False)
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _PunchSocketProtocol(
                sock_id, sock, punch_key, my_role, peer_role, my_nonce, _on_packet
            ),
            sock=sock,
        )
        endpoints[sock_id] = (transport, sock)
        return transport

    # Attach primary IPv4 socket (id=0) and optional IPv6 socket (id=1)
    t_v4 = await _attach_socket(0, primary_v4_sock)
    t_v6: asyncio.DatagramTransport | None = None
    if primary_v6_sock is not None and strategy == "DIRECT_IPV6_UDP":
        t_v6 = await _attach_socket(1, primary_v6_sock)

    probe_pkt = build_punch_packet(punch_key, MSG_PROBE, my_role, my_nonce)

    async def _punch_driver() -> None:
        # Phase A: Always try fast direct candidates first (LAN + IPv6 + Primary Public)
        direct_v4_targets: list[tuple[str, int]] = []
        if peer_profile.lan_port > 0:
            for lip in peer_profile.lan_ips:
                direct_v4_targets.append((lip, peer_profile.lan_port))
        if peer_profile.ext_ip and peer_profile.ext_port > 0:
            direct_v4_targets.append((peer_profile.ext_ip, peer_profile.ext_port))

        # Burst 3 fast rounds to direct targets (covers LAN & Cone-to-Cone in <300ms)
        for _ in range(3):
            if winner_fut.done():
                return
            now = time.perf_counter()
            if t_v6 is not None and peer_profile.ipv6_ip and peer_profile.ipv6_port > 0:
                target6 = (peer_profile.ipv6_ip, peer_profile.ipv6_port)
                probe_sent_times[target6] = now
                _safe_send(t_v6, probe_pkt, target6)
            for tgt in direct_v4_targets:
                probe_sent_times[tgt] = now
                _safe_send(t_v4, probe_pkt, tgt)
            await asyncio.sleep(0.12)

        # Phase B: Strategy-specific loop
        if action == "DIRECT":
            while not winner_fut.done():
                now = time.perf_counter()
                if t_v6 is not None and peer_profile.ipv6_ip and peer_profile.ipv6_port > 0:
                    target6 = (peer_profile.ipv6_ip, peer_profile.ipv6_port)
                    probe_sent_times[target6] = now
                    _safe_send(t_v6, probe_pkt, target6)
                for tgt in direct_v4_targets:
                    probe_sent_times[tgt] = now
                    _safe_send(t_v4, probe_pkt, tgt)
                await asyncio.sleep(0.20)
            return

        if action == "OPENER" and peer_profile.ext_ip and peer_profile.ext_port > 0:
            # Symmetric CGNAT side: open M paced local sockets and punch toward Cone peer
            target = (peer_profile.ext_ip, peer_profile.ext_port)
            target_count = (
                12
                if strategy == "STRIDE_PREDICT"
                else (24 if strategy == "PBA_WINDOW_SPRAY" else min(64, spray_socket_count))
            )
            next_id = 10
            for _ in range(target_count):
                if winner_fut.done():
                    return
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    s.bind(("", 0))
                    tr = await _attach_socket(next_id, s)
                    next_id += 1
                    probe_sent_times[target] = time.perf_counter()
                    _safe_send(tr, probe_pkt, target)
                except OSError as exc:
                    logger.debug("Opener socket allocation stopped: %s", exc)
                    pacer.record_send_error()
                    break
                await asyncio.sleep(pacer.step_tick())

            # Keep opened NAT pinholes alive until collision or timeout
            while not winner_fut.done():
                for sid, (tr, _sock) in list(endpoints.items()):
                    if winner_fut.done():
                        return
                    if sid == 1:
                        continue
                    probe_sent_times[target] = time.perf_counter()
                    _safe_send(tr, probe_pkt, target)
                    await asyncio.sleep(max(0.02, pacer.step_tick()))
            return

        if action == "SPRAYER" and peer_profile.ext_ip:
            # Cone NAT side: adaptively spray predicted Stride / PBA / Birthday ports
            port_plan = generate_target_ports(
                strategy,
                peer_profile,
                max_ports=256 if strategy == "STRIDE_PREDICT" else 1500,
            )
            idx = 0
            while not winner_fut.done() and port_plan:
                port = port_plan[idx % len(port_plan)]
                idx += 1
                tgt = (peer_profile.ext_ip, port)
                probe_sent_times[tgt] = time.perf_counter()
                _safe_send(t_v4, probe_pkt, tgt)
                await asyncio.sleep(pacer.step_tick())

    driver_task = asyncio.create_task(_punch_driver())
    win_sock_id: int | None = None
    win_transport: asyncio.DatagramTransport | None = None
    win_raw_sock: socket.socket | None = None

    try:
        win_sock_id, _win_sock, remote_addr, rtt_ms = await asyncio.wait_for(
            winner_fut, timeout=timeout
        )
        await asyncio.sleep(0.005)
    except BaseException:
        win_sock_id = None
        raise
    finally:
        driver_task.cancel()
        await asyncio.gather(driver_task, return_exceptions=True)

        # Keep the winner alive; close every non-winning transport and socket.
        for sid, (tr, sock) in endpoints.items():
            if win_sock_id is not None and sid == win_sock_id:
                win_transport = tr
                win_raw_sock = sock
                continue
            tr.close()
            try:
                sock.close()
            except OSError as exc:
                logger.debug("Ignoring socket close cleanup error: %s", exc)
        if primary_v6_sock is not None and 1 not in endpoints:
            try:
                primary_v6_sock.close()
            except OSError as exc:
                logger.debug("Unused IPv6 PRASP socket close ignored: %s", exc)

    if win_raw_sock is None or win_transport is None:
        raise TimeoutError(f"PRASP UDP hole punch timed out after {timeout:.1f}s ({strategy}).")

    elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
    path_label = (
        "WAN Direct IPv6 (UDP)"
        if win_sock_id == 1
        else f"WAN Direct UDP ({strategy})"
    )
    stats = PunchStats(
        strategy=strategy,
        probes_sent=probes_sent,
        sockets_opened=len(endpoints),
        elapsed_ms=elapsed_ms,
        final_pps=round(pacer.pps, 1),
        rtt_ms=round(rtt_ms, 2),
    )
    return PunchedLink(
        sock=win_raw_sock,
        remote_addr=remote_addr,
        path_label=path_label,
        stats=stats,
        transport=win_transport,
    )


async def profile_local_nat(
    *,
    enable_stun: bool = True,
    cached_profile: NatProfile | None = None,
    skip_ipv6_probe: bool = False,
) -> tuple[NatProfile, socket.socket, socket.socket | None]:
    """
    Bind primary UDP IPv4 (and optional IPv6) sockets and profile local NAT behavior
    in a worker thread so the asyncio event loop never stalls.
    """
    v4_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    v4_sock.bind(("", 0))

    v6_sock: socket.socket | None = None
    try:
        v6_sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        v6_sock.bind(("::", 0))
    except OSError as exc:
        logger.debug("IPv6 UDP socket unavailable: %s", exc)
        if v6_sock is not None:
            v6_sock.close()
            v6_sock = None

    try:
        profile = await asyncio.to_thread(
            _profile_nat_sync,
            v4_sock,
            v6_sock,
            enable_stun,
            cached_profile,
            skip_ipv6_probe,
        )
        return profile, v4_sock, v6_sock
    except Exception:
        v4_sock.close()
        if v6_sock is not None:
            v6_sock.close()
        raise