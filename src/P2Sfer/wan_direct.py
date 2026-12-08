"""
Unified 5-Tier Direct-First WAN Connection Ladder (`P2Sfer.wan_direct`).

Connection Priority Order (Zero Relay Bandwidth by Default):
  Tier 0: Local LAN IPv4 (TCP)                   -> Full 2.5 GbE / Wi-Fi speed
  Tier 1: Global IPv6 Direct (TCP)               -> Bypasses IPv4 CGNAT completely
  Tier 2: Role-Reversal / Direct Public (TCP)    -> Full ISP speed if 1 peer has open TCP
  Tier 3: PRASP Adaptive UDP Punch + UDPStream   -> Defeats Home NAT & 1-Sided 4G/5G CGNAT
  Tier 4: Opt-In Self-Hosted Blind Relay         -> Disabled by default; runs ONLY if
                                                    explicitly configured AND Tiers 0-3 fail

Returns a `WanConnection` holding `(reader, writer)` ready to pass straight into:
  - `send_file_session(..., stream=(conn.reader, conn.writer))`
  - `handle_receiver_session(conn.reader, conn.writer, ...)`
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import logging
import secrets
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .nat_punch import (
    NatProfile,
    PunchStats,
    _profile_nat_sync,
    execute_prasp_punch,
    profile_local_nat,
)
from .signaling import (
    DEFAULT_NTFY_BASE_URL,
    SignalingChannel,
    SignalingKeys,
    WanTicket,
)
from .udp_stream import (
    UDPStreamReader,
    UDPStreamWriter,
    create_udp_stream,
    derive_stream_token,
)

logger = logging.getLogger("P2Sfer.wan_direct")

ELECT_MAGIC = b"P2PE"
ELECT_COMMIT = b"COMMIT\x01\x01"
ELECT_REJECT = b"REJECT\x00\x00"
ELECT_OKAY = b"OKAY!!\x01\x01"

ROLE_BYTE_SENDER = b"S"
ROLE_BYTE_RECEIVER = b"R"

TCP_STAGGER_S = 0.20
TCP_PER_TRY_TIMEOUT_S = 2.5
DEFAULT_TCP_PHASE_TIMEOUT_S = 4.0
DEFAULT_UDP_PHASE_TIMEOUT_S = 12.0


@dataclass
class RelayOptInConfig:
    """Optional user-configured blind TLS relay (OFF by default)."""

    host: str
    port: int
    token: str | None = None
    fingerprint: str | None = None
    use_tls: bool = True
    insecure: bool = False


@dataclass
class WanConnection:
    """Established bidirectional stream ready for `protocol.py`."""

    reader: asyncio.StreamReader | UDPStreamReader
    writer: asyncio.StreamWriter | UDPStreamWriter
    path_label: str
    transport_kind: str  # "tcp" | "udp_prasp" | "relay"
    rtt_ms: float
    local_nat: NatProfile
    peer_nat: NatProfile
    punch_stats: PunchStats | None = None


@dataclass
class _TcpCandidate:
    kind: str  # "lan" | "ipv6" | "upnp"
    host: str
    port: int
    priority: int


@dataclass(frozen=True)
class _NetworkPrewarmEntry:
    local_ip: str
    lan_ipv4: tuple[str, ...]
    global_ipv6: tuple[str, ...]
    nat_profile: NatProfile
    ipv6_udp_available: bool
    created_at: float


class NetworkPrewarmCache:
    def __init__(self, ttl_seconds: float = 150.0) -> None:
        if ttl_seconds <= 0:
            raise ValueError("Network prewarm cache TTL must be positive.")
        self.ttl_seconds = ttl_seconds
        self._entry: _NetworkPrewarmEntry | None = None
        self._lock = threading.Lock()

    def get(
        self, local_ip: str, *, now: float | None = None
    ) -> _NetworkPrewarmEntry | None:
        timestamp = time.monotonic() if now is None else now
        with self._lock:
            entry = self._entry
            if entry is None:
                return None
            if entry.local_ip != local_ip or timestamp - entry.created_at >= self.ttl_seconds:
                self._entry = None
                return None
            return entry

    def put(
        self,
        local_ip: str,
        lan_ipv4: list[str],
        global_ipv6: list[str],
        nat_profile: NatProfile,
        *,
        now: float | None = None,
    ) -> None:
        timestamp = time.monotonic() if now is None else now
        cached_profile = NatProfile(
            mapping_type=nat_profile.mapping_type,
            dominant_stride=nat_profile.dominant_stride,
            pba_block_start=nat_profile.pba_block_start,
            pba_block_size=nat_profile.pba_block_size,
        )
        entry = _NetworkPrewarmEntry(
            local_ip=local_ip,
            lan_ipv4=tuple(lan_ipv4),
            global_ipv6=tuple(global_ipv6),
            nat_profile=cached_profile,
            ipv6_udp_available=bool(nat_profile.ipv6_ip),
            created_at=timestamp,
        )
        with self._lock:
            self._entry = entry

    def invalidate(self) -> None:
        with self._lock:
            self._entry = None


NETWORK_PREWARM_CACHE = NetworkPrewarmCache()


def _detect_primary_lan_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("10.255.255.255", 1))
            ip = sock.getsockname()[0]
            return ip if not ip.startswith(("127.", "169.254.")) else ""
    except OSError as exc:
        logger.debug("LAN IP cache key detection skipped: %s", exc)
        return ""


def _probe_network_prewarm_sync() -> tuple[list[str], list[str], NatProfile]:
    lan_ipv4, global_ipv6 = _collect_local_tcp_ips()
    v4_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    v6_sock: socket.socket | None = None
    try:
        v4_sock.bind(("", 0))
        try:
            v6_sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            v6_sock.bind(("::", 0))
        except OSError as exc:
            logger.debug("Prewarm IPv6 UDP socket unavailable: %s", exc)
            if v6_sock is not None:
                v6_sock.close()
                v6_sock = None
        nat_profile = _profile_nat_sync(v4_sock, v6_sock, enable_stun=True)
        return lan_ipv4, global_ipv6, nat_profile
    finally:
        v4_sock.close()
        if v6_sock is not None:
            v6_sock.close()


async def prewarm_network_cache() -> None:
    local_ip = await asyncio.to_thread(_detect_primary_lan_ip)
    if NETWORK_PREWARM_CACHE.get(local_ip) is not None:
        return
    try:
        lan_ipv4, global_ipv6, nat_profile = await asyncio.to_thread(
            _probe_network_prewarm_sync
        )
    except OSError as exc:
        logger.info("Network prewarm probe unavailable: %s", exc)
        return
    if await asyncio.to_thread(_detect_primary_lan_ip) != local_ip:
        logger.info("Network changed during prewarm; discarding stale network results.")
        return
    NETWORK_PREWARM_CACHE.put(local_ip, lan_ipv4, global_ipv6, nat_profile)


def _collect_local_tcp_ips() -> tuple[list[str], list[str]]:
    """Collect valid LAN IPv4 addresses and globally routable IPv6 addresses."""
    lan_v4: list[str] = []
    global_v6: list[str] = []

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            ip = s.getsockname()[0]
            if not ip.startswith(("127.", "169.254.")):
                lan_v4.append(ip)
    except OSError as exc:
        logger.debug("Primary IPv4 route detection skipped: %s", exc)

    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip not in lan_v4 and not ip.startswith(("127.", "169.254.")):
                lan_v4.append(ip)
    except OSError as exc:
        logger.debug("Hostname IPv4 enumeration skipped: %s", exc)

    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET6):
            raw = info[4][0].split("%")[0]
            try:
                addr6 = ipaddress.IPv6Address(raw)
                if addr6.is_global and not addr6.is_private and raw not in global_v6:
                    global_v6.append(raw)
            except ValueError:
                continue
    except OSError as exc:
        logger.debug("Hostname IPv6 enumeration skipped: %s", exc)

    return lan_v4[:4], global_v6[:3]


async def _start_dual_stack_tcp_listeners(
    on_client: Callable[[asyncio.StreamReader, asyncio.StreamWriter], Any],
    bind_port: int = 0,
) -> tuple[list[asyncio.AbstractServer], int, int]:
    """
    Start separate IPv4 and IPv6 TCP listeners explicitly so IPv6 failures are logged
    clearly instead of silently breaking dual-stack support.
    Returns (servers, ipv4_port, ipv6_port).
    """
    servers: list[asyncio.AbstractServer] = []
    v4_port = 0
    v6_port = 0

    try:
        srv_v4 = await asyncio.start_server(
            on_client,
            # Remote peer needs to reach this ephemeral listener; encrypted pairing follows on the stream.
            host="0.0.0.0",  # nosec B104
            port=bind_port,
            family=socket.AF_INET,
        )
        v4_port = srv_v4.sockets[0].getsockname()[1]
        servers.append(srv_v4)
    except OSError as exc:
        logger.warning("IPv4 TCP listener unavailable: %s", exc)

    sock_v6: socket.socket | None = None
    try:
        sock_v6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        sock_v6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "IPV6_V6ONLY"):
            sock_v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock_v6.bind(("::", bind_port or v4_port or 0))
        sock_v6.listen(16)
        srv_v6 = await asyncio.start_server(on_client, sock=sock_v6)
        v6_port = srv_v6.sockets[0].getsockname()[1]
        servers.append(srv_v6)
    except OSError as exc:
        if sock_v6 is not None:
            sock_v6.close()
        logger.info("IPv6 TCP listener unavailable on this host (%s); continuing with IPv4.", exc)

    return servers, v4_port, v6_port


def _election_mac(
    election_key: bytes,
    direction_tag: bytes,
    chal_a: bytes,
    chal_d: bytes,
    signer_role: bytes,
) -> bytes:
    msg = direction_tag + chal_a + chal_d + signer_role
    return hmac.new(election_key, msg, hashlib.sha256).digest()[:16]


async def _close_writer_quietly(writer: asyncio.StreamWriter) -> None:
    try:
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
    except Exception as exc:
        logger.debug("Quiet writer close ignored: %s", exc)


async def _authenticate_tcp_channel(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    *,
    election_key: bytes,
    is_acceptor: bool,
    is_sender: bool,
    timeout: float = 2.0,
) -> float:
    """
    Mutual HMAC-SHA256 challenge-response over a candidate TCP socket.
    Runs completely lock-free so unauthenticated scanners cannot stall or DoS pairing.
    Returns measured RTT in milliseconds, or raises PermissionError on auth failure.
    """
    my_role = ROLE_BYTE_SENDER if is_sender else ROLE_BYTE_RECEIVER
    peer_role = ROLE_BYTE_RECEIVER if is_sender else ROLE_BYTE_SENDER

    if is_acceptor:
        chal_a = secrets.token_bytes(16)
        t0 = time.perf_counter()
        writer.write(ELECT_MAGIC + chal_a)
        await asyncio.wait_for(writer.drain(), timeout=timeout)

        reply = await asyncio.wait_for(reader.readexactly(36), timeout=timeout)
        rtt_ms = (time.perf_counter() - t0) * 1000.0
        if reply[:4] != ELECT_MAGIC:
            raise PermissionError("Invalid election magic from dialer.")
        chal_d = reply[4:20]
        peer_mac = reply[20:36]
        expected = _election_mac(election_key, b"dial|", chal_a, chal_d, peer_role)
        if not hmac.compare_digest(peer_mac, expected):
            raise PermissionError("Invalid dialer election HMAC.")

        my_mac = _election_mac(election_key, b"accp|", chal_d, chal_a, my_role)
        writer.write(my_mac)
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        return max(0.2, rtt_ms)

    # Dialer side
    init = await asyncio.wait_for(reader.readexactly(20), timeout=timeout)
    if init[:4] != ELECT_MAGIC:
        raise PermissionError("Invalid election magic from acceptor.")
    chal_a = init[4:20]
    chal_d = secrets.token_bytes(16)
    my_mac = _election_mac(election_key, b"dial|", chal_a, chal_d, my_role)

    t0 = time.perf_counter()
    writer.write(ELECT_MAGIC + chal_d + my_mac)
    await asyncio.wait_for(writer.drain(), timeout=timeout)

    peer_mac = await asyncio.wait_for(reader.readexactly(16), timeout=timeout)
    rtt_ms = (time.perf_counter() - t0) * 1000.0
    expected = _election_mac(election_key, b"accp|", chal_d, chal_a, peer_role)
    if not hmac.compare_digest(peer_mac, expected):
        raise PermissionError("Invalid acceptor election HMAC.")
    return max(0.2, rtt_ms)


async def _race_direct_tcp(
    *,
    election_key: bytes,
    is_sender: bool,
    local_tcp_servers: list[asyncio.AbstractServer],
    inbound_queue: asyncio.Queue[tuple[asyncio.StreamReader, asyncio.StreamWriter]],
    peer_tcp_candidates: list[_TcpCandidate],
    timeout: float = DEFAULT_TCP_PHASE_TIMEOUT_S,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, str, float] | None:
    """
    Bi-directional Happy-Eyeballs TCP race with Role Reversal and sole-referee
    election (Receiver commits the winning authenticated socket; Sender obeys).
    Returns (reader, writer, path_label, rtt_ms) or None if no direct TCP path succeeded.
    """
    loop = asyncio.get_running_loop()
    winner_fut: asyncio.Future[tuple[asyncio.StreamReader, asyncio.StreamWriter, str, float]] = (
        loop.create_future()
    )
    # Lock is ONLY acquired AFTER mutual HMAC authentication succeeds!
    referee_lock = asyncio.Lock()
    active_tasks: set[asyncio.Task[None]] = set()

    async def _finalize_authenticated_socket(
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        path_label: str,
        rtt_ms: float,
    ) -> None:
        if not is_sender:
            # Receiver is the sole Referee (prevents split-brain across Role Reversal)
            async with referee_lock:
                if winner_fut.done():
                    try:
                        writer.write(ELECT_REJECT)
                        await asyncio.wait_for(writer.drain(), timeout=0.5)
                    except Exception as exc:
                        logger.debug("Referee reject send ignored: %s", exc)
                    await _close_writer_quietly(writer)
                    return

                try:
                    writer.write(ELECT_COMMIT)
                    await asyncio.wait_for(writer.drain(), timeout=1.5)
                    ack = await asyncio.wait_for(reader.readexactly(8), timeout=1.5)
                    if ack != ELECT_OKAY:
                        await _close_writer_quietly(writer)
                        return
                except Exception as exc:
                    logger.debug("Referee commit handshake failed on %s: %s", path_label, exc)
                    await _close_writer_quietly(writer)
                    return

                if not winner_fut.done():
                    winner_fut.set_result((reader, writer, path_label, rtt_ms))
                    return
                await _close_writer_quietly(writer)
            return

        # Sender awaits Receiver's COMMIT / REJECT verdict
        try:
            verdict = await asyncio.wait_for(reader.readexactly(8), timeout=2.0)
            if verdict != ELECT_COMMIT or winner_fut.done():
                await _close_writer_quietly(writer)
                return
            writer.write(ELECT_OKAY)
            await asyncio.wait_for(writer.drain(), timeout=1.5)
            if not winner_fut.done():
                winner_fut.set_result((reader, writer, path_label, rtt_ms))
                return
            await _close_writer_quietly(writer)
        except Exception as exc:
            logger.debug("Sender verdict wait failed on %s: %s", path_label, exc)
            await _close_writer_quietly(writer)

    async def _handle_inbound(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        if winner_fut.done():
            await _close_writer_quietly(writer)
            return
        try:
            rtt_ms = await _authenticate_tcp_channel(
                reader,
                writer,
                election_key=election_key,
                is_acceptor=True,
                is_sender=is_sender,
            )
        except Exception as exc:
            logger.debug("Dropped unauthenticated inbound TCP socket: %s", exc)
            await _close_writer_quietly(writer)
            return

        peername = writer.get_extra_info("peername")
        peer_ip = str(peername[0]) if peername else ""
        label = _classify_tcp_label(peer_ip, inbound=True)
        await _finalize_authenticated_socket(reader, writer, label, rtt_ms)

    async def _dial_candidate(cand: _TcpCandidate) -> None:
        if winner_fut.done():
            return
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(cand.host, cand.port),
                timeout=TCP_PER_TRY_TIMEOUT_S,
            )
        except Exception as exc:
            logger.debug("TCP dial %s:%d failed: %s", cand.host, cand.port, exc)
            return

        if winner_fut.done():
            await _close_writer_quietly(writer)
            return

        try:
            rtt_ms = await _authenticate_tcp_channel(
                reader,
                writer,
                election_key=election_key,
                is_acceptor=False,
                is_sender=is_sender,
            )
        except Exception as exc:
            logger.debug("Outbound TCP auth failed on %s:%d: %s", cand.host, cand.port, exc)
            await _close_writer_quietly(writer)
            return

        label = {
            "lan": "LAN Direct (TCP)",
            "ipv6": "WAN Direct IPv6 (TCP)",
            "upnp": "WAN Direct UPnP (TCP)",
        }.get(cand.kind, "Direct (TCP)")
        await _finalize_authenticated_socket(reader, writer, label, rtt_ms)

    async def _inbound_pump() -> None:
        while not winner_fut.done():
            reader, writer = await inbound_queue.get()
            t = asyncio.create_task(_handle_inbound(reader, writer))
            active_tasks.add(t)
            t.add_done_callback(active_tasks.discard)

    async def _outbound_driver() -> None:
        ordered = sorted(peer_tcp_candidates, key=lambda c: c.priority)
        for cand in ordered:
            if winner_fut.done():
                return
            t = asyncio.create_task(_dial_candidate(cand))
            active_tasks.add(t)
            t.add_done_callback(active_tasks.discard)
            try:
                await asyncio.wait_for(asyncio.shield(winner_fut), timeout=TCP_STAGGER_S)
                return
            except asyncio.TimeoutError:
                continue

    pump_task = asyncio.create_task(_inbound_pump())
    driver_task = asyncio.create_task(_outbound_driver())

    try:
        return await asyncio.wait_for(winner_fut, timeout=timeout)
    except asyncio.TimeoutError:
        return None
    finally:
        pump_task.cancel()
        driver_task.cancel()
        for t in list(active_tasks):
            t.cancel()
        await asyncio.gather(pump_task, driver_task, *active_tasks, return_exceptions=True)

        # Drain any queued inbound sockets that arrived right as the race ended
        while not inbound_queue.empty():
            try:
                _r, w = inbound_queue.get_nowait()
                await _close_writer_quietly(w)
            except asyncio.QueueEmpty:
                break

        for srv in local_tcp_servers:
            srv.close()
            try:
                await asyncio.wait_for(srv.wait_closed(), timeout=0.5)
            except Exception as exc:
                logger.debug("TCP listener close ignored: %s", exc)


def _classify_tcp_label(peer_ip: str, *, inbound: bool) -> str:
    try:
        addr = ipaddress.ip_address(peer_ip.split("%")[0])
        if addr.version == 6 and addr.is_global:
            return "WAN Direct IPv6 (TCP)"
        if addr.is_private or addr.is_loopback:
            return "LAN Direct (TCP)"
    except ValueError:
        pass
    return "WAN Direct Reverse (TCP)" if inbound else "WAN Direct (TCP)"


def _parse_peer_tcp_candidates(raw_list: list[Any]) -> list[_TcpCandidate]:
    prio_map = {"lan": 0, "ipv6": 1, "upnp": 2}
    out: list[_TcpCandidate] = []
    for item in raw_list[:12]:
        if isinstance(item, list) and len(item) == 3:
            kind, host, port = str(item[0]), str(item[1]), int(item[2])
            if kind in prio_map and host and 1 <= port <= 65535:
                out.append(_TcpCandidate(kind=kind, host=host, port=port, priority=prio_map[kind]))
    return out


async def establish_direct_wan_connection(
    *,
    ticket: WanTicket,
    is_sender: bool,
    enable_https_signaling: bool = True,
    enable_lan_signaling: bool = True,
    enable_stun: bool = True,
    broker_base_url: str = DEFAULT_NTFY_BASE_URL,
    signaling_timeout: float = 35.0,
    tcp_timeout: float = DEFAULT_TCP_PHASE_TIMEOUT_S,
    udp_timeout: float = DEFAULT_UDP_PHASE_TIMEOUT_S,
    udp_idle_timeout: float = 18.0,
    allow_tcp: bool = True,
    relay_opt_in: RelayOptInConfig | None = None,
    on_status: Callable[[str], None] | None = None,
) -> WanConnection:
    """
    Execute the full 5-Tier Direct-First Connection Ladder and return a verified
    `(reader, writer)` stream for `protocol.py`.

    Relay is OFF by default (`relay_opt_in=None`) and is ONLY used if explicitly
    requested by the user AND all direct LAN/IPv6/TCP/PRASP-UDP tiers fail.
    """
    emit = on_status or (lambda msg: logger.info("%s", msg))
    role = "OFFER" if not is_sender else "ANSWER"

    # Step 1: Profile local NAT on real UDP punch sockets + open dual-stack TCP listeners
    emit("Profiling local NAT & network interfaces...")
    local_ip = await asyncio.to_thread(_detect_primary_lan_ip)
    prewarmed = NETWORK_PREWARM_CACHE.get(local_ip)
    if prewarmed is None:
        local_nat, v4_udp_sock, v6_udp_sock = await profile_local_nat(
            enable_stun=enable_stun
        )
        lan_v4, global_v6 = await asyncio.to_thread(_collect_local_tcp_ips)
        if enable_stun and await asyncio.to_thread(_detect_primary_lan_ip) == local_ip:
            NETWORK_PREWARM_CACHE.put(local_ip, lan_v4, global_v6, local_nat)
    else:
        local_nat, v4_udp_sock, v6_udp_sock = await profile_local_nat(
            enable_stun=enable_stun,
            cached_profile=prewarmed.nat_profile if enable_stun else None,
            skip_ipv6_probe=enable_stun and not prewarmed.ipv6_udp_available,
        )
        lan_v4 = list(prewarmed.lan_ipv4)
        global_v6 = list(prewarmed.global_ipv6)

    inbound_tcp_q: asyncio.Queue[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = (
        asyncio.Queue(maxsize=32)
    )

    def _on_inbound_tcp(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            inbound_tcp_q.put_nowait((r, w))
        except asyncio.QueueFull:
            asyncio.create_task(_close_writer_quietly(w))

    tcp_servers: list[asyncio.AbstractServer] = []
    tcp_cands_raw: list[list[Any]] = []
    if allow_tcp:
        tcp_servers, v4_tcp_port, v6_tcp_port = await _start_dual_stack_tcp_listeners(
            _on_inbound_tcp
        )
        if v4_tcp_port > 0:
            for ip in lan_v4:
                tcp_cands_raw.append(["lan", ip, v4_tcp_port])
            tcp_cands_raw.append(["lan", "127.0.0.1", v4_tcp_port])
        if v6_tcp_port > 0:
            for ip6 in global_v6:
                tcp_cands_raw.append(["ipv6", ip6, v6_tcp_port])

    local_card = {
        "nat": local_nat.to_dict(),
        "tcp": tcp_cands_raw,
    }

    # Step 2: Single zero-oracle encrypted signaling exchange
    emit(f"Exchanging encrypted candidates (NAT={local_nat.mapping_type})...")
    channel = SignalingChannel(
        ticket,
        role=role,
        enable_https=enable_https_signaling,
        enable_lan_udp=enable_lan_signaling,
        broker_base_url=broker_base_url,
    )
    keys: SignalingKeys = await channel.prepare_keys()
    try:
        peer_card = await channel.exchange(local_card, timeout=signaling_timeout)
    except Exception:
        for srv in tcp_servers:
            srv.close()
        v4_udp_sock.close()
        if v6_udp_sock is not None:
            v6_udp_sock.close()
        raise

    peer_nat = NatProfile.from_dict(peer_card.get("nat", {}))
    peer_tcp_cands = _parse_peer_tcp_candidates(peer_card.get("tcp", []))

    # Step 3: Tiers 0-2 — Direct TCP Race (LAN + Global IPv6 + Role Reversal)
    if allow_tcp:
        emit("Trying Direct TCP (LAN / IPv6 / Role-Reversal)...")
        tcp_win = await _race_direct_tcp(
            election_key=keys.election_key,
            is_sender=is_sender,
            local_tcp_servers=tcp_servers,
            inbound_queue=inbound_tcp_q,
            peer_tcp_candidates=peer_tcp_cands,
            timeout=tcp_timeout,
        )
        if tcp_win is not None:
            reader, writer, path_label, rtt_ms = tcp_win
            v4_udp_sock.close()
            if v6_udp_sock is not None:
                v6_udp_sock.close()
            emit(f"Connected via {path_label} ({rtt_ms:.1f} ms)")
            return WanConnection(
                reader=reader,
                writer=writer,
                path_label=path_label,
                transport_kind="tcp",
                rtt_ms=round(rtt_ms, 2),
                local_nat=local_nat,
                peer_nat=peer_nat,
            )
    else:
        for srv in tcp_servers:
            srv.close()

    # Step 4: Tier 3 — PRASP Direct UDP Hole Punching + Reliable UDPStream
    emit(
        f"Direct TCP unavailable; starting PRASP UDP Hole Punch "
        f"({local_nat.mapping_type} <-> {peer_nat.mapping_type})..."
    )
    punch_error: Exception | None = None
    try:
        punched = await execute_prasp_punch(
            punch_key=keys.punch_key,
            is_sender=is_sender,
            local_profile=local_nat,
            peer_profile=peer_nat,
            primary_v4_sock=v4_udp_sock,
            primary_v6_sock=v6_udp_sock,
            timeout=udp_timeout,
        )
        stream_token = derive_stream_token(keys.punch_key)
        try:
            if punched.transport is None:
                raise RuntimeError("PRASP punch returned no UDP transport.")
            u_reader, u_writer = await create_udp_stream(
                punched.sock,
                punched.remote_addr,
                conn_token=stream_token,
                initial_rtt_ms=punched.stats.rtt_ms,
                idle_timeout=udp_idle_timeout,
                transport=punched.transport,
            )
        except BaseException:
            punched.close()
            raise
        emit(
            f"Connected via {punched.path_label} "
            f"({punched.stats.elapsed_ms:.0f} ms, {punched.stats.probes_sent} probes)"
        )
        return WanConnection(
            reader=u_reader,
            writer=u_writer,
            path_label=punched.path_label,
            transport_kind="udp_prasp",
            rtt_ms=punched.stats.rtt_ms,
            local_nat=local_nat,
            peer_nat=peer_nat,
            punch_stats=punched.stats,
        )
    except Exception as exc:
        punch_error = exc
        logger.info("PRASP direct UDP traversal did not succeed: %s", exc)

    # Step 5: Tier 4 — Strictly Opt-In Blind TLS Relay Fallback (only if user passed --relay)
    if relay_opt_in is not None:
        emit(f"Direct paths blocked; falling back to opt-in blind relay {relay_opt_in.host}:{relay_opt_in.port}...")
        from . import relay as relay_mod  # Lazy import so relay stays optional

        t0 = time.perf_counter()
        role_op = "dial" if is_sender else "listen"
        relay_cfg = relay_mod.RelayConfig(
            host=relay_opt_in.host,
            port=relay_opt_in.port,
            token=relay_opt_in.token,
            fingerprint=(
                relay_mod.normalize_fingerprint(relay_opt_in.fingerprint)
                if relay_opt_in.fingerprint
                else None
            ),
            tls=(relay_opt_in.use_tls and not relay_opt_in.insecure),
        )
        r_reader, r_writer, _paired_msg = await relay_mod.open_relay_stream(
            relay_cfg, ticket.mailbox_id, role=role_op
        )
        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        relay_path_label = (
            "WAN Opt-In Blind Relay (TLS)"
            if relay_opt_in.use_tls
            else "WAN Opt-In Blind Relay (TCP)"
        )
        emit(f"Connected via {relay_path_label} ({rtt_ms:.1f} ms)")
        return WanConnection(
            reader=r_reader,
            writer=r_writer,
            path_label=relay_path_label,
            transport_kind="relay",
            rtt_ms=rtt_ms,
            local_nat=local_nat,
            peer_nat=peer_nat,
        )

    raise ConnectionError(
        f"Direct P2P connection failed across all zero-relay tiers "
        f"(Local={local_nat.mapping_type}, Peer={peer_nat.mapping_type}). "
        f"PRASP detail: {punch_error}. "
        f"Tip: Enable IPv6 on either network, or pass --relay <host:port> for "
        f"strict Symmetric-to-Symmetric CGNAT links."
    )