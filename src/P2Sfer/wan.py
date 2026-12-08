"""Steps 1, 3, 4 & 5B: Multi-Candidate Ticket, Staggered TCP Racing, Reliable UDP Hole Punching, Reply-Code Signaling & STUN/UPnP.

Provides:
  - Step 1: Compact `WAN1-<base32>` multi-candidate tickets (`Candidate`, `make_ticket`, `parse_ticket`,
    `local_lan_ips`) and leak-free staggered parallel TCP racing (`race_connect`).
  - Steps 3 & 4: Serverless STUN UDP Hole Punching (`UDPHolePunchStream`, `punch_udp_session`) and
    compact Reply-Code signaling (`make_reply_code`, `parse_reply_code`) yielding a standard
    `(StreamReader, StreamWriter)` pair for `protocol.py`.
  - Step 5B: Pure-stdlib RFC 5389 STUN NAT classifier (`probe_nat_profile`), STP-inspired deterministic
    host priority election (`elect_transport_host`), Auto-UPnP IGD port mapping, and ephemeral tunnel fallback.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import inspect
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import socket
import struct
# Used only to launch the optional reverse tunnel with a fixed argv and no shell.
import subprocess  # nosec B404
import time
import urllib.parse
import urllib.request
# UPnP device descriptions are read with a strict byte cap before XML parsing.
import xml.etree.ElementTree as ET  # nosec B405
import zlib
from dataclasses import dataclass
from typing import Callable

try:
    from .relay import (
        RelayConfig,
        make_ticket as make_relay_ticket,
        new_room_id,
        send_via_relay,
        serve_via_relay,
        split_ticket as split_relay_ticket,
        with_retries,
    )
except ImportError:
    from P2Sfer.relay import (  # type: ignore[no-redef]
        RelayConfig,
        make_ticket as make_relay_ticket,
        new_room_id,
        send_via_relay,
        serve_via_relay,
        split_ticket as split_relay_ticket,
        with_retries,
    )

logger = logging.getLogger("P2Sfer.wan")

# =====================================================================
# STEP 1: Multi-Candidate Ticket & Staggered TCP Racer (Happy Eyeballs)
# =====================================================================

PRIORITY: dict[str, int] = {"lan": 0, "upnp": 1, "pub": 2, "udp": 3}
LABEL: dict[str, str] = {
    "lan": "LAN",
    "upnp": "Direct",
    "pub": "Direct",
    "udp": "Direct-UDP",
    "relay": "Relay",
}
MAX_TICKET_DECOMPRESSED = 4096
STAGGER = 0.25
PER_TRY_TIMEOUT = 4.0


@dataclass(frozen=True)
class Candidate:
    kind: str
    host: str
    port: int


def make_ticket(code: str, cands: list[Candidate]) -> str:
    """Create a compact `WAN1-<base32>` multi-candidate ticket."""
    if not cands:
        raise ValueError("Ticket requires at least one candidate.")
    ordered = sorted(cands, key=lambda c: PRIORITY.get(c.kind, 99))
    raw = json.dumps(
        {
            "v": 1,
            "code": code,
            "cands": [[c.kind, c.host, int(c.port)] for c in ordered],
        },
        separators=(",", ":"),
    ).encode("utf-8")
    compressed = zlib.compress(raw, level=9)
    b32 = base64.b32encode(compressed).decode("ascii").rstrip("=")
    return f"WAN1-{b32}"


def parse_ticket(t: str) -> tuple[str, list[Candidate]]:
    """Parse a `WAN1-<base32>` ticket into `(code, [Candidate, ...])` with decompression bounds."""
    cleaned = t.strip()
    if not cleaned.startswith("WAN1-"):
        raise ValueError("Invalid ticket prefix (expected 'WAN1-').")
    body = cleaned.removeprefix("WAN1-").upper()
    body += "=" * (-len(body) % 8)
    raw_compressed = base64.b32decode(body, casefold=True)

    decomp = zlib.decompressobj()
    raw_json = decomp.decompress(raw_compressed, max_length=MAX_TICKET_DECOMPRESSED)
    if decomp.unconsumed_tail:
        raise ValueError("Ticket payload exceeds maximum allowed size.")

    d = json.loads(raw_json.decode("utf-8"))
    if not isinstance(d, dict) or d.get("v") != 1:
        raise ValueError(f"Unsupported ticket version: {d.get('v')}")

    code = str(d["code"])
    cands = [
        Candidate(str(kind), str(host), int(port))
        for kind, host, port in d.get("cands", [])
    ]
    if not cands:
        raise ValueError("Ticket contains no connection candidates.")
    return code, cands


def local_lan_ips(include_loopback: bool = False) -> list[str]:
    """
    Collect all active IPv4 LAN/Hotspot addresses (Wi-Fi, Ethernet, Mobile Hotspot 192.168.137.x / 172.20.10.x),
    keeping the primary outbound interface IP first.
    """
    primary_ip: str | None = None
    for probe_target in (("10.255.255.255", 1), ("8.8.8.8", 80), ("192.168.1.1", 80)):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(probe_target)
                cand = s.getsockname()[0]
                if not cand.startswith(("127.", "169.254.", "0.")):
                    primary_ip = cand
                    break
        except OSError:
            continue

    other_ips: set[str] = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = str(info[4][0])
            if not ip.startswith(("127.", "169.254.", "0.")) and ip != primary_ip:
                other_ips.add(ip)
    except OSError as exc:
        logger.debug("Hostname LAN IP enumeration skipped: %s", exc)

    # Enumerate all adapters via ifaddr if available (captures phone hotspot & secondary Wi-Fi adapters)
    try:
        import ifaddr  # type: ignore[import-not-found]

        for adapter in ifaddr.get_adapters():
            for ip_obj in adapter.ips:
                if isinstance(ip_obj.ip, str):
                    ip = ip_obj.ip
                    if not ip.startswith(("127.", "169.254.", "0.")) and ip != primary_ip:
                        other_ips.add(ip)
    except Exception as exc:
        logger.debug("ifaddr enumeration skipped: %s", exc)

    ordered: list[str] = []
    if primary_ip:
        ordered.append(primary_ip)
    ordered.extend(sorted(other_ips))
    if include_loopback and "127.0.0.1" not in ordered:
        ordered.append("127.0.0.1")
    return ordered


def collect_local_candidates(
    port: int,
    upnp_ip: str | None = None,
    public_ip: str | None = None,
    public_port: int | None = None,
    udp_port: int | None = None,
    include_loopback: bool = True,
) -> list[Candidate]:
    """Build ordered `Candidate` list (`lan` -> `upnp` -> `pub` -> `udp`) for the receiver."""
    cands: list[Candidate] = []
    seen: set[tuple[str, str, int]] = set()
    for ip in local_lan_ips(include_loopback=include_loopback):
        if ("lan", ip, port) not in seen:
            cands.append(Candidate("lan", ip, port))
            seen.add(("lan", ip, port))
    if upnp_ip and ("upnp", upnp_ip, port) not in seen:
        cands.append(Candidate("upnp", upnp_ip, port))
        seen.add(("upnp", upnp_ip, port))
    ext_port = int(public_port) if public_port else port
    if public_ip and ("pub", public_ip, ext_port) not in seen:
        cands.append(Candidate("pub", public_ip, ext_port))
        seen.add(("pub", public_ip, ext_port))
    if public_ip and udp_port and ("udp", public_ip, int(udp_port)) not in seen:
        cands.append(Candidate("udp", public_ip, int(udp_port)))
        seen.add(("udp", public_ip, int(udp_port)))
    return cands


async def _try_candidate(
    c: Candidate,
    per_try_timeout: float = PER_TRY_TIMEOUT,
) -> tuple[Candidate, asyncio.StreamReader, asyncio.StreamWriter]:
    r, w = await asyncio.wait_for(
        asyncio.open_connection(c.host, c.port),
        timeout=per_try_timeout,
    )
    try:
        return c, r, w
    except BaseException:
        w.close()
        try:
            await w.wait_closed()
        except OSError as close_exc:
            logger.debug("Candidate close ignored: %s", close_exc)
        raise


async def _close_loser_task(t: asyncio.Task) -> None:
    """Cancel and close any losing task's StreamWriter so no sockets leak."""
    if not t.done():
        t.cancel()
    try:
        res = await t
    except BaseException:
        return
    if res is not None:
        _, _, w = res
        w.close()
        try:
            await w.wait_closed()
        except OSError as close_exc:
            logger.debug("Loser writer close ignored: %s", close_exc)


async def race_connect(
    cands: list[Candidate],
    stagger: float = STAGGER,
    per_try_timeout: float = PER_TRY_TIMEOUT,
    on_attempt: Callable[[str], None] | None = None,
) -> tuple[Candidate, asyncio.StreamReader, asyncio.StreamWriter]:
    """
    Happy-Eyeballs staggered TCP racer.
    Starts candidate N+1 after `stagger` seconds if N has not finished.
    Returns `(winning_candidate, reader, writer)` and guarantees all losing sockets are closed.
    """
    tcp_cands = [c for c in cands if c.kind != "udp"]
    if not tcp_cands:
        raise ConnectionError("No TCP candidates provided to race_connect.")

    ordered = sorted(tcp_cands, key=lambda c: PRIORITY.get(c.kind, 99))
    tasks: list[asyncio.Task] = []
    pending: set[asyncio.Task] = set()
    task_cand: dict[asyncio.Task, Candidate] = {}
    failures: list[str] = []
    winner_task: asyncio.Task | None = None

    try:
        for c in ordered:
            if on_attempt is not None:
                on_attempt(f"Trying {LABEL.get(c.kind, c.kind)} ({c.host}:{c.port})...")
            t = asyncio.create_task(_try_candidate(c, per_try_timeout=per_try_timeout))
            tasks.append(t)
            pending.add(t)
            task_cand[t] = c

            done, pending = await asyncio.wait(
                pending, timeout=stagger, return_when=asyncio.FIRST_COMPLETED
            )
            for d in done:
                exc = d.exception()
                if exc is None and winner_task is None:
                    winner_task = d
                elif exc is not None:
                    dc = task_cand.get(d, c)
                    failures.append(f"{dc.kind}({dc.host}:{dc.port}): {type(exc).__name__}")

            if winner_task is not None:
                return winner_task.result()

        while pending:
            done, pending = await asyncio.wait(
                pending, return_when=asyncio.FIRST_COMPLETED
            )
            for d in done:
                exc = d.exception()
                if exc is None and winner_task is None:
                    winner_task = d
                elif exc is not None:
                    dc = task_cand.get(d)
                    if dc is not None:
                        failures.append(f"{dc.kind}({dc.host}:{dc.port}): {type(exc).__name__}")
                    else:
                        failures.append(f"{type(exc).__name__}: {exc}")

            if winner_task is not None:
                return winner_task.result()

        tried_kinds = ", ".join(sorted({LABEL.get(c.kind, c.kind) for c in ordered}))
        detail = "; ".join(failures) if failures else "no response"
        raise ConnectionError(
            f"All candidates failed (tried: {tried_kinds}; {detail}). "
            "Likely cause: Windows Firewall on Public/Hotspot network, hairpin NAT, or CGNAT blocking incoming TCP."
        )
    finally:
        losers = [t for t in tasks if t is not winner_task]
        if losers:
            await asyncio.gather(
                *(_close_loser_task(t) for t in losers), return_exceptions=True
            )


# =====================================================================
# STEPS 3 & 4: Serverless Reply-Code Signaling & Reliable UDP Hole Punch
# =====================================================================

UDP_MAGIC = b"P2PU"
UDP_PKT_SYN = 0x01
UDP_PKT_ACK = 0x02
UDP_PKT_DATA = 0x03
UDP_PKT_DATA_ACK = 0x04
UDP_PKT_FIN = 0x05
UDP_MTU_PAYLOAD = 1200  # 9-byte transport header keeps the UDP payload below the IPv6 minimum-MTU limit.


def make_reply_code(cands: list[Candidate]) -> str:
    """Encode sender's STUN/LAN UDP candidates into a compact `WAN1R-<base32>` reply code."""
    if not cands:
        raise ValueError("Reply code requires at least one candidate.")
    raw = json.dumps(
        {"v": 1, "cands": [[c.kind, c.host, int(c.port)] for c in cands]},
        separators=(",", ":"),
    ).encode("utf-8")
    compressed = zlib.compress(raw, level=9)
    b32 = base64.b32encode(compressed).decode("ascii").rstrip("=")
    return f"WAN1R-{b32}"


def parse_reply_code(reply: str) -> list[Candidate]:
    """Decode a `WAN1R-<base32>` reply code into `[Candidate, ...]`."""
    cleaned = reply.strip()
    if not cleaned.startswith("WAN1R-"):
        raise ValueError("Invalid reply code prefix (expected 'WAN1R-').")
    body = cleaned.removeprefix("WAN1R-").upper()
    body += "=" * (-len(body) % 8)
    raw_compressed = base64.b32decode(body, casefold=True)
    decomp = zlib.decompressobj()
    raw_json = decomp.decompress(raw_compressed, max_length=MAX_TICKET_DECOMPRESSED)
    if decomp.unconsumed_tail:
        raise ValueError("Reply code exceeds maximum decompressed size.")
    d = json.loads(raw_json.decode("utf-8"))
    if not isinstance(d, dict) or d.get("v") != 1:
        raise ValueError("Unsupported reply code version.")
    return [Candidate(str(k), str(h), int(p)) for k, h, p in d.get("cands", [])]


class _UDPReliableWriter:
    """StreamWriter-compatible adapter over a hole-punched UDP socket."""

    def __init__(self, proto: "_UDPReliableProtocol"):
        self._proto = proto
        self._buf = bytearray()

    def write(self, data: bytes | bytearray | memoryview) -> None:
        self._buf.extend(data)

    async def drain(self) -> None:
        while self._buf:
            chunk = bytes(self._buf[:UDP_MTU_PAYLOAD])
            del self._buf[:UDP_MTU_PAYLOAD]
            await self._proto.send_reliable(chunk)

    def is_closing(self) -> bool:
        return self._proto._closed_event.is_set()

    def close(self) -> None:
        self._proto.close()

    async def wait_closed(self) -> None:
        await self._proto.wait_closed()

    def get_extra_info(self, name: str, default=None):
        if name == "peername":
            return self._proto.peer_addr
        if name == "socket":
            return None
        return default


class _UDPReliableProtocol(asyncio.DatagramProtocol):
    """Stop-and-wait / windowed reliable ordered byte stream over a punched UDP socket."""

    def __init__(self, reader: asyncio.StreamReader):
        self.reader = reader
        self.transport: asyncio.DatagramTransport | None = None
        self.peer_addr: tuple[str, int] | None = None
        self.connected_event = asyncio.Event()
        self._closed_event = asyncio.Event()
        self._tx_seq = 0
        self._rx_expected_seq = 1
        self._ack_events: dict[int, asyncio.Event] = {}
        self._send_lock = asyncio.Lock()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if len(data) < 9 or data[:4] != UDP_MAGIC:
            return
        ptype = data[4]
        seq = struct.unpack("!I", data[5:9])[0]
        payload = data[9:]

        if ptype in (UDP_PKT_SYN, UDP_PKT_ACK):
            if self.peer_addr is None:
                self.peer_addr = addr
            if ptype == UDP_PKT_SYN and self.transport is not None:
                ack_pkt = UDP_MAGIC + bytes([UDP_PKT_ACK]) + struct.pack("!I", 0)
                self.transport.sendto(ack_pkt, addr)
            self.connected_event.set()
            return

        if ptype == UDP_PKT_DATA and self.transport is not None:
            if self.peer_addr is None:
                self.peer_addr = addr
            if seq == self._rx_expected_seq:
                self._rx_expected_seq += 1
                self.reader.feed_data(payload)
            ack_pkt = UDP_MAGIC + bytes([UDP_PKT_DATA_ACK]) + struct.pack("!I", seq)
            self.transport.sendto(ack_pkt, addr)
            return

        if ptype == UDP_PKT_DATA_ACK:
            ev = self._ack_events.get(seq)
            if ev is not None:
                ev.set()
            return

        if ptype == UDP_PKT_FIN:
            self.reader.feed_eof()
            self._closed_event.set()

    def error_received(self, exc: Exception) -> None:
        logger.debug("UDP protocol error: %s", exc)

    def connection_lost(self, exc: Exception | None) -> None:
        self.reader.feed_eof()
        self._closed_event.set()

    async def send_reliable(self, payload: bytes) -> None:
        if self.transport is None or self.peer_addr is None:
            raise ConnectionError("UDP stream is not connected.")
        async with self._send_lock:
            self._tx_seq += 1
            seq = self._tx_seq
            ev = asyncio.Event()
            self._ack_events[seq] = ev
            pkt = UDP_MAGIC + bytes([UDP_PKT_DATA]) + struct.pack("!I", seq) + payload
            try:
                for attempt in range(25):
                    if self._closed_event.is_set():
                        raise ConnectionResetError("UDP stream closed by peer.")
                    self.transport.sendto(pkt, self.peer_addr)
                    try:
                        await asyncio.wait_for(ev.wait(), timeout=0.15 if attempt < 5 else 0.35)
                        return
                    except asyncio.TimeoutError:
                        continue
                raise TimeoutError(f"UDP reliable frame {seq} timed out after retries.")
            finally:
                self._ack_events.pop(seq, None)

    def close(self) -> None:
        if self.transport is not None and self.peer_addr is not None:
            try:
                fin = UDP_MAGIC + bytes([UDP_PKT_FIN]) + struct.pack("!I", 0)
                self.transport.sendto(fin, self.peer_addr)
            except OSError:
                pass
        if self.transport is not None:
            self.transport.close()
        self._closed_event.set()

    async def wait_closed(self) -> None:
        await self._closed_event.wait()


async def punch_udp_stream(
    local_sock: socket.socket,
    remote_cands: list[Candidate],
    timeout: float = 12.0,
) -> tuple[asyncio.StreamReader, _UDPReliableWriter]:
    """
    Simultaneously send UDP SYN probes to all `remote_cands` using the pre-bound `local_sock`
    until a bidirectional hole is punched, then return `(StreamReader, StreamWriter)`.
    """
    loop = asyncio.get_running_loop()
    local_sock.setblocking(False)
    reader = asyncio.StreamReader()
    transport, proto = await loop.create_datagram_endpoint(
        lambda: _UDPReliableProtocol(reader),
        sock=local_sock,
    )
    syn_pkt = UDP_MAGIC + bytes([UDP_PKT_SYN]) + struct.pack("!I", 0)
    t_end = time.monotonic() + timeout
    try:
        while time.monotonic() < t_end and not proto.connected_event.is_set():
            for c in remote_cands:
                try:
                    transport.sendto(syn_pkt, (c.host, c.port))
                except OSError:
                    pass
            try:
                await asyncio.wait_for(proto.connected_event.wait(), timeout=0.2)
                break
            except asyncio.TimeoutError:
                continue
        if not proto.connected_event.is_set():
            transport.close()
            raise ConnectionError("UDP hole punching timed out.")
        # Send one extra ACK to make sure peer exits its SYN loop
        if proto.peer_addr is not None:
            ack_pkt = UDP_MAGIC + bytes([UDP_PKT_ACK]) + struct.pack("!I", 0)
            transport.sendto(ack_pkt, proto.peer_addr)
        return reader, _UDPReliableWriter(proto)
    except BaseException:
        transport.close()
        raise


# =====================================================================
# STEP 5B: RFC 5389 STUN, STP Host Election & Backward-Compatible WAN
# =====================================================================

STUN_MAGIC_COOKIE = 0x2112A442
STUN_BINDING_REQUEST = 0x0001
STUN_BINDING_RESPONSE = 0x0101
STUN_ATTR_MAPPED_ADDRESS = 0x0001
STUN_ATTR_XOR_MAPPED_ADDRESS = 0x0020
ATTR_MAPPED_ADDRESS = STUN_ATTR_MAPPED_ADDRESS
ATTR_XOR_MAPPED_ADDRESS = STUN_ATTR_XOR_MAPPED_ADDRESS

DEFAULT_STUN_SERVERS: tuple[tuple[str, int], ...] = (
    ("stun.l.google.com", 19302),
    ("stun1.l.google.com", 19302),
    ("stun.cloudflare.com", 3478),
)

NAT_TIER_OPEN_OR_CONE = 1
NAT_TIER_RESTRICTED = 2
NAT_TIER_SYMMETRIC_CGNAT = 3
NAT_TIER_OFFLINE_UNKNOWN = NAT_TIER_SYMMETRIC_CGNAT


@dataclass(frozen=True)
class NATProfile:
    node_id: str
    local_ip: str
    public_ip: str | None
    public_port: int | None
    nat_type: str
    nat_tier: int

    @property
    def stp_priority_vector(self) -> tuple[int, str]:
        """Lower tuple wins Root Host election (IEEE 802.1D STP style)."""
        return (self.nat_tier, self.node_id)

    @property
    def can_accept_direct(self) -> bool:
        return self.nat_tier == NAT_TIER_OPEN_OR_CONE


def build_stun_binding_request(tx_id: bytes | None = None) -> tuple[bytes, bytes]:
    """Construct a 20-byte RFC 5389 STUN Binding Request."""
    if tx_id is None:
        tx_id = secrets.token_bytes(12)
    if len(tx_id) != 12:
        raise ValueError("STUN transaction ID must be exactly 12 bytes.")
    pkt = struct.pack("!HHI12s", STUN_BINDING_REQUEST, 0, STUN_MAGIC_COOKIE, tx_id)
    return pkt, tx_id


def _build_stun_binding_request(tx_id: bytes | None = None) -> bytes:
    """Compatibility wrapper returning only the STUN request packet."""
    return build_stun_binding_request(tx_id)[0]


def parse_stun_binding_response(data: bytes, expected_tx_id: bytes) -> tuple[str, int] | None:
    """Parse RFC 5389 STUN Binding Response and return `(public_ip, public_port)`."""
    if len(data) < 20:
        return None
    msg_type, msg_len, cookie, tx_id = struct.unpack("!HHI12s", data[:20])
    if msg_type != STUN_BINDING_RESPONSE or cookie != STUN_MAGIC_COOKIE or tx_id != expected_tx_id:
        return None

    offset = 20
    end = min(len(data), 20 + msg_len)
    while offset + 4 <= end:
        attr_type, attr_len = struct.unpack("!HH", data[offset : offset + 4])
        val = data[offset + 4 : offset + 4 + attr_len]
        if len(val) < attr_len:
            break

        if attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS and len(val) >= 8:
            family = val[1]
            xport = struct.unpack("!H", val[2:4])[0]
            port = xport ^ (STUN_MAGIC_COOKIE >> 16)
            if family == 0x01:
                xip = struct.unpack("!I", val[4:8])[0]
                ip_int = xip ^ STUN_MAGIC_COOKIE
                ip_str = str(ipaddress.IPv4Address(ip_int))
                return ip_str, port

        elif attr_type == STUN_ATTR_MAPPED_ADDRESS and len(val) >= 8:
            family = val[1]
            port = struct.unpack("!H", val[2:4])[0]
            if family == 0x01:
                ip_int = struct.unpack("!I", val[4:8])[0]
                ip_str = str(ipaddress.IPv4Address(ip_int))
                return ip_str, port

        padded_len = (attr_len + 3) & ~3
        offset += 4 + padded_len
    return None


def _parse_stun_response(data: bytes, expected_tx_id: bytes) -> tuple[str, int] | None:
    """Compatibility alias for the original STUN response parser name."""
    return parse_stun_binding_response(data, expected_tx_id)


def _probe_stun_sync(
    stun_servers: tuple[tuple[str, int], ...],
    timeout: float = 1.5,
    bind_port: int = 0,
) -> tuple[str, str | None, int | None, str, int]:
    primary_ips = local_lan_ips(include_loopback=True)
    local_ip = primary_ips[0] if primary_ips else "127.0.0.1"

    results: list[tuple[str, int]] = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            # STUN replies must return to the socket regardless of the selected local interface.
            sock.bind(("0.0.0.0", bind_port))  # nosec B104
        except OSError:
            # Fall back to an OS-assigned port while retaining wildcard receive reachability.
            sock.bind(("0.0.0.0", 0))  # nosec B104
        for host, port in stun_servers[:2]:
            try:
                infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
                if not infos:
                    continue
                target = infos[0][4]
                req, tx_id = build_stun_binding_request()
                sock.sendto(req, target)
                raw, _ = sock.recvfrom(512)
                parsed = parse_stun_binding_response(raw, tx_id)
                if parsed is not None:
                    results.append(parsed)
            except OSError as exc:
                logger.debug("STUN query to %s:%d failed: %s", host, port, exc)
    finally:
        sock.close()

    if not results:
        return local_ip, None, None, "UDP_BLOCKED_OR_OFFLINE", NAT_TIER_SYMMETRIC_CGNAT

    pub_ip, pub_port = results[0]
    if len(results) >= 2:
        ip2, port2 = results[1]
        if pub_ip == ip2 and pub_port == port2:
            return local_ip, pub_ip, pub_port, "OPEN_OR_CONE_NAT", NAT_TIER_OPEN_OR_CONE
        return local_ip, pub_ip, pub_port, "SYMMETRIC_CGNAT", NAT_TIER_SYMMETRIC_CGNAT

    return local_ip, pub_ip, pub_port, "RESTRICTED_OR_SINGLE_STUN", NAT_TIER_RESTRICTED


def probe_nat_profile_sync(
    stun_servers: tuple[tuple[str, int], ...] = DEFAULT_STUN_SERVERS,
    timeout: float = 1.5,
    node_id: str | None = None,
) -> NATProfile:
    """Synchronous wrapper for callers and tests that are not running an event loop."""
    return asyncio.run(probe_nat_profile(stun_servers, timeout, node_id))


async def probe_nat_profile(
    stun_servers: tuple[tuple[str, int], ...] = DEFAULT_STUN_SERVERS,
    timeout: float = 1.5,
    node_id: str | None = None,
    bind_port: int = 0,
) -> NATProfile:
    """Probe STUN servers from a single UDP socket to classify NAT/CGNAT and STP priority."""
    nid = node_id or hashlib.blake2b(
        f"{socket.gethostname()}-{os.getpid()}".encode("utf-8"), digest_size=8
    ).hexdigest()
    local_ip, pub_ip, pub_port, nat_type, nat_tier = await asyncio.to_thread(
        _probe_stun_sync, stun_servers, timeout, bind_port
    )
    return NATProfile(
        node_id=nid,
        local_ip=local_ip,
        public_ip=pub_ip,
        public_port=pub_port,
        nat_type=nat_type,
        nat_tier=nat_tier,
    )


def elect_transport_host(peer_a: NATProfile, peer_b: NATProfile) -> str:
    """Return which peer should host, using the STP Priority Vector `(nat_tier, node_id)`."""
    return "local" if peer_a.stp_priority_vector <= peer_b.stp_priority_vector else "peer"


def make_wan_ticket(
    room: str,
    code: str,
    direct_host: str | None = None,
    direct_port: int | None = None,
) -> str:
    """Build backward-compatible `<room>:<code>` or `<room>@<host>:<port>:<code>` ticket."""
    if direct_host and direct_port:
        return f"{room.strip()}@{direct_host.strip()}:{int(direct_port)}:{code.strip()}"
    return make_relay_ticket(room, code)


def extract_wan_candidates(raw: str) -> list[Candidate]:
    """Return full list of `Candidate` endpoints if `raw` is a `WAN1-` ticket, else empty list."""
    cleaned = raw.strip()
    if cleaned.startswith("WAN1-"):
        try:
            _, cands = parse_ticket(cleaned)
            return cands
        except Exception as exc:
            logger.debug("WAN1 ticket candidate extraction failed: %s", exc)
    return []


def split_wan_ticket(
    raw: str,
    default_port: int = 9999,
) -> tuple[str | None, str | None, int | None, str]:
    """
    Parse any supported ticket format:
      1. Step 1 `WAN1-<base32>` multi-candidate ticket -> `(None, first_host, first_port, code)`
      2. Extended `<room>@<host>:<port>:<code>` -> `(room, host, port, code)`
      3. Standard `<room>:<code>` -> `(room, None, None, code)`
      4. Plain `<code_only>` -> `(None, None, None, code)`
    """
    cleaned = raw.strip()
    if cleaned.startswith("WAN1-"):
        code, cands = parse_ticket(cleaned)
        first = cands[0]
        return None, first.host, first.port, code

    m = re.match(r"^([0-9a-fA-F]{16,64})@([^:]+):(\d{1,5}):(.+)$", cleaned)
    if m:
        room, host, port_s, code = m.group(1).lower(), m.group(2), int(m.group(3)), m.group(4).strip()
        return room, host, port_s, code

    room, code = split_relay_ticket(cleaned)
    if room:
        return room, None, None, code
    return None, None, None, cleaned


# =====================================================================
# Zero-Config UPnP Port Mapping & Ephemeral Tunnel Helpers
# =====================================================================

def _discover_upnp_control_url_sync(timeout: float = 1.5) -> tuple[str, str] | None:
    ssdp_req = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 1\r\n"
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
    ).encode("ascii")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.settimeout(timeout)
    try:
        sock.sendto(ssdp_req, ("239.255.255.250", 1900))
        resp, _ = sock.recvfrom(4096)
    except OSError:
        return None
    finally:
        sock.close()

    text = resp.decode("iso-8859-1", errors="replace")
    loc_match = re.search(r"(?i)^LOCATION:\s*(http://[^\r\n]+)", text, re.MULTILINE)
    if not loc_match:
        return None
    location_url = loc_match.group(1).strip()
    parsed_loc = urllib.parse.urlsplit(location_url)
    if parsed_loc.scheme != "http":
        return None

    try:
        req = urllib.request.Request(location_url, headers={"User-Agent": "p2p-lan/2.0"})
        # Fetch the SSDP-advertised HTTP device URL with a timeout and a 64 KiB response cap.
        with urllib.request.urlopen(req, timeout=timeout) as r:  # nosec B310
            xml_bytes = r.read(65536)
    except OSError:
        return None

    try:
        # Parse only the UPnP description response bounded above to 64 KiB.
        root = ET.fromstring(xml_bytes)  # nosec B314
    except ET.ParseError:
        return None

    for service in root.iter():
        if service.tag.endswith("service"):
            stype = ""
            ctrl = ""
            for child in service:
                if child.tag.endswith("serviceType") and child.text:
                    stype = child.text.strip()
                elif child.tag.endswith("controlURL") and child.text:
                    ctrl = child.text.strip()
            if ("WANIPConnection" in stype or "WANPPPConnection" in stype) and ctrl:
                full_ctrl = urllib.parse.urljoin(location_url, ctrl)
                return full_ctrl, stype
    return None


def try_upnp_forward_sync(port: int, timeout: float = 1.5) -> str | None:
    """Attempt UPnP IGD AddPortMapping for TCP `port` and return external IP if successful."""
    found = _discover_upnp_control_url_sync(timeout=timeout)
    if not found:
        return None
    ctrl_url, stype = found
    lan_ips = local_lan_ips(include_loopback=False)
    if not lan_ips:
        return None
    local_ip = lan_ips[0]

    soap_add = f"""<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
<s:Body>
<u:AddPortMapping xmlns:u="{stype}">
<NewRemoteHost></NewRemoteHost>
<NewExternalPort>{int(port)}</NewExternalPort>
<NewProtocol>TCP</NewProtocol>
<NewInternalPort>{int(port)}</NewInternalPort>
<NewInternalClient>{local_ip}</NewInternalClient>
<NewEnabled>1</NewEnabled>
<NewPortMappingDescription>p2p-lan-v2</NewPortMappingDescription>
<NewLeaseDuration>3600</NewLeaseDuration>
</u:AddPortMapping>
</s:Body>
</s:Envelope>""".encode("utf-8")

    try:
        req = urllib.request.Request(
            ctrl_url,
            data=soap_add,
            headers={
                "Content-Type": 'text/xml; charset="utf-8"',
                "SOAPAction": f'"{stype}#AddPortMapping"',
            },
            method="POST",
        )
        # Send SOAP only to the discovered UPnP control URL, with a bounded timeout.
        with urllib.request.urlopen(req, timeout=timeout) as r:  # nosec B310
            if r.status != 200:
                return None
    except OSError:
        return None

    soap_ip = f"""<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
<s:Body><u:GetExternalIPAddress xmlns:u="{stype}"></u:GetExternalIPAddress></s:Body>
</s:Envelope>""".encode("utf-8")

    try:
        req_ip = urllib.request.Request(
            ctrl_url,
            data=soap_ip,
            headers={
                "Content-Type": 'text/xml; charset="utf-8"',
                "SOAPAction": f'"{stype}#GetExternalIPAddress"',
            },
            method="POST",
        )
        # The external-address response is read with an 8 KiB cap.
        with urllib.request.urlopen(req_ip, timeout=timeout) as r:  # nosec B310
            body = r.read(8192).decode("utf-8", errors="replace")
            m = re.search(r"<NewExternalIPAddress>([^<]+)</NewExternalIPAddress>", body)
            if m:
                return m.group(1).strip()
    except OSError as exc:
        logger.debug("UPnP external IP query failed: %s", exc)
    return None


def remove_upnp_forward_sync(port: int, timeout: float = 1.5) -> bool:
    """Remove UPnP port mapping on shutdown."""
    found = _discover_upnp_control_url_sync(timeout=timeout)
    if not found:
        return False
    ctrl_url, stype = found
    soap_del = f"""<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
<s:Body>
<u:DeletePortMapping xmlns:u="{stype}">
<NewRemoteHost></NewRemoteHost>
<NewExternalPort>{int(port)}</NewExternalPort>
<NewProtocol>TCP</NewProtocol>
</u:DeletePortMapping>
</s:Body>
</s:Envelope>""".encode("utf-8")
    try:
        req = urllib.request.Request(
            ctrl_url,
            data=soap_del,
            headers={
                "Content-Type": 'text/xml; charset="utf-8"',
                "SOAPAction": f'"{stype}#DeletePortMapping"',
            },
            method="POST",
        )
        # Remove the mapping through the discovered UPnP control URL with a bounded timeout.
        with urllib.request.urlopen(req, timeout=timeout) as r:  # nosec B310
            return r.status == 200
    except OSError:
        return False


class EphemeralTunnel:
    """Wrapper around an optional background TCP tunnel process (Option 3 CGNAT bypass)."""

    def __init__(self, proc: object, public_host: str, public_port: int):
        self.proc = proc
        self.public_host = public_host
        self.public_port = public_port

    def stop_sync(self) -> None:
        poll = getattr(self.proc, "poll", None)
        if callable(poll) and poll() is None:
            terminate = getattr(self.proc, "terminate", None)
            if callable(terminate):
                try:
                    terminate()
                except OSError:
                    pass


def _start_ephemeral_tcp_tunnel_sync(local_port: int, timeout: float = 5.0) -> EphemeralTunnel | None:
    """
    Option 3: If UPnP fails (e.g. phone hotspot / STC 4G CGNAT), attempt to open a zero-config
    ephemeral reverse TCP tunnel using built-in Windows OpenSSH (`ssh.exe`) or `bore` so the
    receiver gets a working public TCP address automatically without any server setup.
    """
    ssh_bin = shutil.which("ssh")
    if not ssh_bin:
        return None

    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    cmd = [
        ssh_bin,
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "ConnectTimeout=4",
        "-o",
        "ServerAliveInterval=15",
        "-R",
        f"0:127.0.0.1:{int(local_port)}",
        "nokey@localhost.run",
    ]
    try:
        # Launch the PATH-resolved SSH client as argv; no shell interprets the tunnel arguments.
        proc = subprocess.Popen(  # nosec B603
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            creationflags=creation_flags,
        )
    except OSError:
        return None

    t0 = time.monotonic()
    pat = re.compile(r"([a-zA-Z0-9.-]+\.(?:lhr\.life|localhost\.run)):(\d{2,5})")
    try:
        while time.monotonic() - t0 < timeout:
            if proc.poll() is not None or proc.stdout is None:
                break
            line = proc.stdout.readline()
            if not line:
                break
            m = pat.search(line)
            if m:
                return EphemeralTunnel(proc, m.group(1), int(m.group(2)))
    except OSError:
        pass

    try:
        proc.terminate()
    except OSError:
        pass
    return None


async def auto_prepare_wan_listener(
    port: int,
    room: str,
    code: str,
    log: Callable[[str], None] = print,
    enable_ephemeral_tunnel: bool = False,
) -> tuple[str, EphemeralTunnel | None, int | None]:
    """
    Prepare a multi-candidate `WAN1-` ticket:
      1. Collects all local LAN & Phone Hotspot IPv4 addresses (`local_lan_ips`).
      2. Attempts Auto-UPnP router port mapping (`upnp`).
      3. Queries STUN for the public IPv4 address and mapped port (`pub`).
      4. Optionally starts an ephemeral tunnel if behind CGNAT without UPnP.
    """
    upnp_ip = await asyncio.to_thread(try_upnp_forward_sync, port)
    prof = await probe_nat_profile(bind_port=port)
    pub_ip = prof.public_ip
    pub_port = prof.public_port or port

    tunnel: EphemeralTunnel | None = None
    if not upnp_ip and enable_ephemeral_tunnel:
        tunnel = await asyncio.to_thread(_start_ephemeral_tcp_tunnel_sync, port)

    cands = collect_local_candidates(
        port=port,
        upnp_ip=upnp_ip,
        public_ip=(tunnel.public_host if tunnel else pub_ip),
        public_port=(tunnel.public_port if tunnel else port),
        udp_port=(prof.public_port if prof.public_ip else None),
        include_loopback=False,
    )
    if not cands:
        cands = [Candidate("lan", "127.0.0.1", port)]

    ticket = make_ticket(code, cands)
    lan_list = ", ".join(c.host for c in cands if c.kind == "lan")
    if upnp_ip:
        log(f"🌐 WAN1 Ticket Ready (LAN [{lan_list}] + UPnP {upnp_ip}:{port}) — Auto-copied!")
    elif tunnel:
        log(f"🌐 WAN1 Ticket Ready (LAN + Tunnel {tunnel.public_host}:{tunnel.public_port}) — Auto-copied!")
    elif pub_ip:
        log(
            f"🌐 WAN1 Ticket Ready (LAN [{lan_list}] + Public TCP {pub_ip}:{port} "
            f"(UDP mapped port {pub_port}, {prof.nat_type})) — Auto-copied!"
        )
    else:
        log(f"🌐 WAN1 Ticket Ready (LAN [{lan_list}]) — Auto-copied to clipboard!")
    return ticket, tunnel, (port if upnp_ip else None)


async def _invoke_send_session_fn(
    send_session_fn: Callable,
    host: str,
    port: int,
    stream: tuple[asyncio.StreamReader, object],
    path_label: str,
):
    """Call `send_session_fn` with 3 or 4 arguments depending on its signature."""
    try:
        params = list(inspect.signature(send_session_fn).parameters.values())
        accepts_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params)
        pos_count = sum(
            1
            for p in params
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        )
        if accepts_varargs or pos_count >= 4:
            return await send_session_fn(host, port, stream, path_label)
    except (ValueError, TypeError):
        pass
    return await send_session_fn(host, port, stream)


async def wan_send_session(
    relay_cfg: RelayConfig | None,
    room: str | None,
    direct_host: str | None,
    direct_port: int,
    send_session_fn: Callable,
    retries: int = 3,
    direct_probe_timeout: float = 4.0,
    candidates: list[Candidate] | None = None,
    log: Callable[[str], None] = print,
) -> str:
    """
    Unified WAN/Direct Sender Orchestrator supporting Step 1 `WAN1-` multi-candidate racing
    and backward-compatible `<room>@<host>:<port>:<code>` / `<room>:<code>` tickets.
    Returns the winning path label (`"LAN"`, `"Direct"`, or `"Relay"`).
    """
    cands_to_race: list[Candidate] = list(candidates) if candidates else []
    if not cands_to_race and direct_host:
        kind = "lan" if direct_host.startswith(("127.", "10.", "192.168.", "172.")) else "pub"
        cands_to_race.append(Candidate(kind, direct_host, direct_port))

    if cands_to_race:
        try:
            win_cand, reader, writer = await race_connect(
                cands_to_race,
                per_try_timeout=direct_probe_timeout,
                on_attempt=log,
            )
            path_label = LABEL.get(win_cand.kind, "Direct")
            log(f"Connected via {path_label} ({win_cand.host}:{win_cand.port})")
            await _invoke_send_session_fn(
                send_session_fn, win_cand.host, win_cand.port, (reader, writer), path_label
            )
            return path_label
        except (OSError, ConnectionError, asyncio.TimeoutError) as exc:
            if not relay_cfg or not room:
                raise
            log(f"[WAN] Direct candidates unreachable ({exc}); falling back to Relay.")

    if relay_cfg and room:
        log(f"[WAN] Connecting via Blind Relay {relay_cfg.host}:{relay_cfg.port} (room {room[:6]}…)...")

        def _over_relay(stream):
            return _invoke_send_session_fn(
                send_session_fn, relay_cfg.host, relay_cfg.port, stream, "Relay"
            )

        await send_via_relay(relay_cfg, room, _over_relay, retries=retries, log=log)
        return "Relay"

    raise ValueError(
        "WAN transfer requires either a WAN1 multi-candidate ticket, a direct endpoint, or a Relay Server."
    )