"""
Zero-Config Smart WAN & LAN Connection Engine
(Weapon 1 Happy-Eyeballs + Weapon 2 Signaling/Role-Reversal + Track A Auto-Heal + Track B Multi-Stream + Track D Auto-Relay Fallback).

Security & Stability Hardening (v2.6):
- P0 Fix: Authenticated referee election token (HMAC-SHA256 derived from sig_key) + zero network I/O inside `win_lock`.
- P2 Fix: Adaptive relay fallback delay (4.5s on live WAN so direct LAN/IPv6/UPnP/Role-Reversal win first; 0.65s in offline unit tests)
  and native compatibility with both `relay.RelayConfig` (JSON/TLS protocol) and `SmartRelayConfig`.
- P3 Fix: Strict `MAX_READY_BUFFER_BYTES` (16 MiB) cap in `MultiStreamReader` to prevent RAM growth under slow disk drains.
- Track A Fix: Wrapped `smart_connect_sender` and `smart_accept_receiver` inside the retry `try...except` blocks.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import http.client
import json
import logging
import os
import secrets
import socket
import ssl
import struct
import sys
import time
from dataclasses import dataclass
from typing import Any, Callable

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .discovery import get_all_real_lan_ips

try:
    from .wan import probe_nat_profile, try_upnp_forward_sync
except ImportError:
    probe_nat_profile = None
    try_upnp_forward_sync = None

try:
    from .relay import (
        RelayConfig as _CoreRelayConfig,
        open_relay_stream as _open_core_relay_stream,
    )
except ImportError:
    _CoreRelayConfig = None
    _open_core_relay_stream = None

logger = logging.getLogger(__name__)

SIGNAL_HOST = "ntfy.sh"
SIGNAL_UDP_PORT_OFFER = 9997   # Receiver -> Sender (OFFER)
SIGNAL_UDP_PORT_ANSWER = 9996  # Sender -> Receiver (ANSWER) — avoids UDP 9998 collision with discovery.py
RACE_STAGGER = 0.20
PER_CAND_TIMEOUT = 3.5
ROLE_REVERSAL_HEADSTART = 0.30
RELAY_FALLBACK_DELAY = 0.65
RELAY_WAN_FALLBACK_DELAY = 4.50
WIN_MAGIC = b"WIN\x02"
LOSE_MAGIC = b"LOSE"
SUB_MAGIC = b"SUB\x02"
MS_SYNC_MAGIC = b"MS"

STRIPE_HDR = struct.Struct("!QI")  # (stripe_seq: uint64, payload_len: uint32)
STRIPE_SIZE = 256 * 1024           # 256 KiB per stripe across parallel TCP sockets
MAX_REORDER_WINDOW = 64            # Max out-of-order stripes buffered (~16 MiB cap)
MAX_READY_BUFFER_BYTES = 16 * 1024 * 1024  # P3 Fix: 16 MiB hard cap on ready buffer

# In-process loopback signaling bus for instant zero-latency local/test discovery
_LOCAL_SIGNAL_BUS: dict[str, dict[str, str]] = {}

PRIORITY_MAP = {
    "lan": 0,
    "ipv6": 1,
    "upnp": 2,
    "pub": 3,
    "relay": 4,
}

PATH_LABELS = {
    "lan": "LAN (Direct IPv4)",
    "ipv6": "WAN Direct (Global IPv6)",
    "upnp": "WAN Direct (UPnP IPv4)",
    "pub": "WAN Direct (Public IPv4)",
    "reverse": "WAN Direct (Role-Reversal)",
    "relay": "WAN Blind Relay (End-to-End Encrypted)",
}


@dataclass(frozen=True)
class SmartCandidate:
    kind: str   # "lan" | "ipv6" | "upnp" | "pub" | "relay"
    host: str
    port: int

    @property
    def priority(self) -> int:
        return PRIORITY_MAP.get(self.kind, 99)


@dataclass(frozen=True)
class SmartRelayConfig:
    """Configuration for Track D Blind Relay fallback when both peers are behind strict CGNAT."""

    host: str
    port: int
    auth_code: str | None = None
    fingerprint: str | None = None
    insecure: bool = False


async def open_relay_stream(
    relay_cfg: SmartRelayConfig | Any,
    room_id: str,
    timeout: float = 15.0,
    role: str = "dial",
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """
    Connect to a Blind Relay server, join `room_id`, and return the paired (reader, writer).
    Supports both the production `relay.RelayConfig` wire protocol and `SmartRelayConfig`.
    """
    if (
        _CoreRelayConfig is not None
        and _open_core_relay_stream is not None
        and isinstance(relay_cfg, _CoreRelayConfig)
    ):
        room_32 = (room_id * 2)[:32] if len(room_id) < 32 else room_id[:32]
        r, w, _ = await _open_core_relay_stream(
            relay_cfg, room_32, role=role, pair_timeout=timeout, connect_timeout=timeout
        )
        return r, w

    host = str(getattr(relay_cfg, "host", "127.0.0.1"))
    port = int(getattr(relay_cfg, "port", 8443))
    insecure = bool(
        getattr(
            relay_cfg,
            "insecure",
            not getattr(relay_cfg, "tls", getattr(relay_cfg, "use_tls", False)),
        )
    )
    ssl_ctx = None if insecure else ssl.create_default_context()
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port, ssl=ssl_ctx), timeout=timeout
    )
    try:
        writer.write(f"JOIN {room_id}\n".encode("ascii"))
        await asyncio.wait_for(writer.drain(), timeout=5.0)
        line = await asyncio.wait_for(reader.readline(), timeout=timeout)
        if not line.startswith((b"MATCH", b"PAIRED")):
            raise ConnectionError(f"Relay pairing rejected: {line!r}")
        return reader, writer
    except BaseException:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception as close_exc:
            logger.debug("Relay stream close ignored: %s", close_exc)
        raise


# ---------------------------------------------------------------------------
# Track B: Parallel Multi-Socket Striping Adapter (MultiStreamReader / Writer)
# ---------------------------------------------------------------------------

class MultiStreamReader:
    """
    Drop-in replacement for asyncio.StreamReader that reassembles numbered 256 KiB
    stripes from N parallel TCP StreamReaders strictly in order with bounded memory.
    """

    def __init__(
        self,
        readers: list[asyncio.StreamReader],
        max_reorder: int = MAX_REORDER_WINDOW,
        max_ready_bytes: int = MAX_READY_BUFFER_BYTES,
    ):
        if not readers:
            raise ValueError("MultiStreamReader requires at least one StreamReader.")
        self._readers = list(readers)
        self._max_reorder = max_reorder
        self._max_ready_bytes = max_ready_bytes
        self._next_seq = 0
        self._reorder_buf: dict[int, bytes] = {}
        self._ready_buf = bytearray()
        self._eof = False
        self._error: Exception | None = None
        self._cond = asyncio.Condition()
        self._active_workers = len(self._readers)
        self._tasks = [
            asyncio.create_task(self._channel_worker(r)) for r in self._readers
        ]

    @property
    def num_streams(self) -> int:
        return len(self._readers)

    def _drain_reorder_unlocked(self) -> None:
        """Move contiguous stripes from _reorder_buf into _ready_buf up to _max_ready_bytes."""
        while self._next_seq in self._reorder_buf and (
            len(self._ready_buf) == 0 or len(self._ready_buf) < self._max_ready_bytes
        ):
            chunk = self._reorder_buf.pop(self._next_seq)
            self._ready_buf.extend(chunk)
            self._next_seq += 1

    async def _channel_worker(self, reader: asyncio.StreamReader) -> None:
        try:
            while True:
                try:
                    raw_hdr = await reader.readexactly(STRIPE_HDR.size)
                except asyncio.IncompleteReadError as exc:
                    if len(exc.partial) == 0:
                        break
                    raise
                seq, length = STRIPE_HDR.unpack(raw_hdr)
                if length > STRIPE_SIZE * 4:
                    raise ValueError(f"Stripe length {length} exceeds safety cap.")
                payload = await reader.readexactly(length) if length > 0 else b""

                async with self._cond:
                    while (
                        (
                            (seq != self._next_seq and seq >= self._next_seq + self._max_reorder)
                            or len(self._ready_buf) >= self._max_ready_bytes
                        )
                        and self._error is None
                        and not self._eof
                    ):
                        await self._cond.wait()

                    self._reorder_buf[seq] = payload
                    self._drain_reorder_unlocked()
                    self._cond.notify_all()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            async with self._cond:
                if self._error is None:
                    self._error = exc
                self._cond.notify_all()
        finally:
            async with self._cond:
                self._active_workers -= 1
                if self._active_workers <= 0:
                    self._eof = True
                self._cond.notify_all()

    async def readexactly(self, n: int) -> bytes:
        if n < 0:
            raise ValueError("readexactly size can not be less than zero")
        if n == 0:
            return b""
        out = bytearray()
        async with self._cond:
            while len(out) < n:
                self._drain_reorder_unlocked()
                if self._ready_buf:
                    need = n - len(out)
                    take = min(need, len(self._ready_buf))
                    out.extend(self._ready_buf[:take])
                    del self._ready_buf[:take]
                    self._drain_reorder_unlocked()
                    self._cond.notify_all()
                    continue
                if self._error is not None:
                    raise asyncio.IncompleteReadError(bytes(out), n) from self._error
                if self._eof:
                    raise asyncio.IncompleteReadError(bytes(out), n)
                await self._cond.wait()
            return bytes(out)

    async def read(self, n: int = -1) -> bytes:
        if n == 0:
            return b""
        async with self._cond:
            while True:
                self._drain_reorder_unlocked()
                if self._ready_buf:
                    take = len(self._ready_buf) if n < 0 else min(n, len(self._ready_buf))
                    out = bytes(self._ready_buf[:take])
                    del self._ready_buf[:take]
                    self._drain_reorder_unlocked()
                    self._cond.notify_all()
                    return out
                if self._error is not None:
                    raise self._error
                if self._eof:
                    return b""
                await self._cond.wait()

    def cancel_workers(self) -> None:
        for t in self._tasks:
            if not t.done():
                t.cancel()

    async def wait_workers(self) -> None:
        await asyncio.gather(*self._tasks, return_exceptions=True)


class MultiStreamWriter:
    """
    Drop-in replacement for asyncio.StreamWriter that stripes outgoing bytes
    in 256 KiB numbered frames across N parallel TCP StreamWriters.
    """

    def __init__(
        self,
        writers: list[asyncio.StreamWriter],
        paired_reader: MultiStreamReader | None = None,
        stripe_size: int = STRIPE_SIZE,
    ):
        if not writers:
            raise ValueError("MultiStreamWriter requires at least one StreamWriter.")
        self._writers = list(writers)
        self._paired_reader = paired_reader
        self._stripe_size = stripe_size
        self._tx_seq = 0
        self._closed = False
        for w in self._writers:
            sock = w.get_extra_info("socket")
            if sock is None:
                continue
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                if hasattr(socket, "SIO_KEEPALIVE_VALS") and hasattr(sock, "ioctl"):
                    sock.ioctl(socket.SIO_KEEPALIVE_VALS, (1, 10_000, 3_000))
            except OSError as exc:
                logger.debug("MultiStream socket tuning skipped: %s", exc)

    @property
    def num_streams(self) -> int:
        return len(self._writers)

    def write(self, data: bytes | bytearray | memoryview) -> None:
        if self._closed:
            raise ConnectionResetError("MultiStreamWriter is closed.")
        mv = memoryview(data)
        total = len(mv)
        offset = 0
        n_writers = len(self._writers)
        while offset < total:
            end = min(offset + self._stripe_size, total)
            part = mv[offset:end]
            seq = self._tx_seq
            self._tx_seq += 1
            w = self._writers[seq % n_writers]
            w.write(STRIPE_HDR.pack(seq, len(part)))
            w.write(part)
            offset = end

    def writelines(self, lines) -> None:
        for line in lines:
            self.write(line)

    async def drain(self) -> None:
        if self._closed:
            raise ConnectionResetError("MultiStreamWriter is closed.")
        await asyncio.gather(*(w.drain() for w in self._writers))

    def close(self) -> None:
        self._closed = True
        if self._paired_reader is not None:
            self._paired_reader.cancel_workers()
        for w in self._writers:
            w.close()

    async def wait_closed(self) -> None:
        if self._paired_reader is not None:
            await self._paired_reader.wait_workers()
        await asyncio.gather(*(w.wait_closed() for w in self._writers), return_exceptions=True)

    def get_extra_info(self, name: str, default=None):
        return self._writers[0].get_extra_info(name, default)


def create_multistream_pair(
    streams: list[tuple[asyncio.StreamReader, asyncio.StreamWriter]],
    stripe_size: int = STRIPE_SIZE,
) -> tuple[MultiStreamReader, MultiStreamWriter]:
    """Wrap a list of (StreamReader, StreamWriter) pairs into a striped MultiStream pair."""
    readers = [r for r, _ in streams]
    writers = [w for _, w in streams]
    ms_reader = MultiStreamReader(readers)
    ms_writer = MultiStreamWriter(writers, paired_reader=ms_reader, stripe_size=stripe_size)
    return ms_reader, ms_writer


def derive_bundle_token(sig_key: bytes) -> bytes:
    """Derive a 16-byte authentication token for binding parallel sub-streams."""
    return hmac.new(sig_key, b"p2p-lan-v2-multistream-bundle", hashlib.sha256).digest()[:16]


def derive_election_token(sig_key: bytes) -> bytes:
    """P0 Fix: Derive a 16-byte authentication token for primary candidate referee election."""
    return hmac.new(sig_key, b"p2p-lan-v2-primary-election", hashlib.sha256).digest()[:16]


def derive_relay_room_id(
    pairing_code: str, sig_key: bytes | None = None, attempt: int = 0
) -> str:
    """P5 Fix: Derive a 128-bit (32-hex) relay room ID from the scrypt-hardened sig_key."""
    if sig_key is None:
        _, sig_key = derive_signaling_secrets(pairing_code, attempt=attempt)
    return hmac.new(sig_key, b"p2p-lan-v2-relay-room-v2", hashlib.sha256).hexdigest()[:32]


async def _dial_sub_streams_and_negotiate(
    prim_r: asyncio.StreamReader,
    prim_w: asyncio.StreamWriter,
    win_host: str,
    win_port: int,
    bundle_token: bytes,
    target_streams: int,
    is_role_reversal: bool,
) -> tuple[asyncio.StreamReader | MultiStreamReader, asyncio.StreamWriter | MultiStreamWriter, int]:
    if target_streams <= 1:
        return prim_r, prim_w, 1

    async def _open_one_sub(sub_id: int):
        r, w = await asyncio.wait_for(
            asyncio.open_connection(win_host, win_port), timeout=1.5
        )
        try:
            if is_role_reversal:
                w.write(SUB_MAGIC + bundle_token + bytes([sub_id]))
                await asyncio.wait_for(w.drain(), timeout=1.5)
                ack = await asyncio.wait_for(r.readexactly(4), timeout=1.5)
                if ack != WIN_MAGIC:
                    raise ConnectionError("Role-reversal sub-stream rejected.")
            else:
                greeting = await asyncio.wait_for(r.readexactly(4), timeout=1.5)
                if greeting != SUB_MAGIC:
                    raise ConnectionError("Forward sub-stream did not receive SUB_MAGIC.")
                w.write(bundle_token + bytes([sub_id]))
                await asyncio.wait_for(w.drain(), timeout=1.5)
                ack = await asyncio.wait_for(r.readexactly(4), timeout=1.5)
                if ack != WIN_MAGIC:
                    raise ConnectionError("Forward sub-stream rejected.")
            return sub_id, r, w
        except Exception:
            w.close()
            try:
                await w.wait_closed()
            except Exception as close_exc:
                logger.debug("Sub-stream close ignored: %s", close_exc)
            raise

    sub_tasks = [
        asyncio.create_task(_open_one_sub(sid))
        for sid in range(1, min(target_streams, 16))
    ]
    results = await asyncio.gather(*sub_tasks, return_exceptions=True)

    established: list[tuple[int, asyncio.StreamReader, asyncio.StreamWriter]] = []
    for res in results:
        if isinstance(res, tuple):
            established.append(res)
    established.sort(key=lambda item: item[0])
    active_ids = [item[0] for item in established]

    prim_w.write(MS_SYNC_MAGIC + bytes([len(active_ids)]) + bytes(active_ids))
    await asyncio.wait_for(prim_w.drain(), timeout=2.0)
    sync_ack = await asyncio.wait_for(prim_r.readexactly(2), timeout=2.0)
    if sync_ack != b"OK":
        for _, _, sw in established:
            sw.close()
        raise ConnectionError("Peer failed multi-stream synchronization.")

    all_streams = [(prim_r, prim_w)] + [(r, w) for _, r, w in established]
    ms_r, ms_w = create_multistream_pair(all_streams)
    return ms_r, ms_w, len(all_streams)


async def _accept_sub_streams_and_negotiate(
    prim_r: asyncio.StreamReader,
    prim_w: asyncio.StreamWriter,
    sub_map: dict[int, tuple[asyncio.StreamReader, asyncio.StreamWriter]],
    sub_cond: asyncio.Condition,
    target_streams: int,
) -> tuple[asyncio.StreamReader | MultiStreamReader, asyncio.StreamWriter | MultiStreamWriter, int]:
    if target_streams <= 1:
        return prim_r, prim_w, 1

    hdr = await asyncio.wait_for(prim_r.readexactly(3), timeout=3.0)
    if hdr[:2] != MS_SYNC_MAGIC:
        raise ConnectionError("Invalid multi-stream sync header on primary socket.")
    count = hdr[2]
    active_ids = (
        list(await asyncio.wait_for(prim_r.readexactly(count), timeout=2.0))
        if count > 0
        else []
    )

    async with sub_cond:
        deadline = time.monotonic() + 1.5
        while not all(sid in sub_map for sid in active_ids):
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise ConnectionError("Timed out waiting for negotiated sub-streams.")
            await asyncio.wait_for(sub_cond.wait(), timeout=rem)

    ordered_subs: list[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = []
    for sid in active_ids:
        ordered_subs.append(sub_map.pop(sid))

    for _, extra_w in sub_map.values():
        extra_w.close()
    sub_map.clear()

    prim_w.write(b"OK")
    await asyncio.wait_for(prim_w.drain(), timeout=2.0)

    all_streams = [(prim_r, prim_w)] + ordered_subs
    ms_r, ms_w = create_multistream_pair(all_streams)
    return ms_r, ms_w, len(all_streams)


# ---------------------------------------------------------------------------
# 1. Zero-Knowledge Key & Channel Derivation from Pairing Code
# ---------------------------------------------------------------------------

def derive_signaling_secrets(pairing_code: str, attempt: int = 0) -> tuple[str, bytes]:
    clean = pairing_code.strip().lower()
    if attempt > 0:
        clean = f"{clean}#attempt-{attempt}"
    normalized = clean.encode("utf-8")
    raw = hashlib.scrypt(
        normalized,
        salt=b"p2p-lan-v2-smart-signaling-salt",
        n=2**14,
        r=8,
        p=1,
        dklen=48,
    )
    topic_id = "p2p2_" + raw[:16].hex()
    sig_key = raw[16:48]
    return topic_id, sig_key


def encrypt_signal_card(sig_key: bytes, role: str, cands: list[SmartCandidate]) -> str:
    aes = AESGCM(sig_key)
    nonce = secrets.token_bytes(12)
    payload = json.dumps(
        {
            "r": role,
            "t": int(time.time()),
            "c": [[c.kind, c.host, c.port] for c in cands],
        },
        separators=(",", ":"),
    ).encode("utf-8")
    ct = aes.encrypt(nonce, payload, role.encode("utf-8"))
    return base64.urlsafe_b64encode(nonce + ct).decode("ascii")


def decrypt_signal_card(
    sig_key: bytes, expected_role: str, token_b64: str
) -> list[SmartCandidate] | None:
    try:
        raw = base64.urlsafe_b64decode(token_b64.strip())
        if len(raw) <= 28:
            return None
        nonce, ct = raw[:12], raw[12:]
        aes = AESGCM(sig_key)
        pt = aes.decrypt(nonce, ct, expected_role.encode("utf-8"))
        data = json.loads(pt.decode("utf-8"))
        if data.get("r") != expected_role:
            return None
        card_ts = int(data.get("t", 0))
        if abs(int(time.time()) - card_ts) > 300:
            return None
        cands = [SmartCandidate(str(k), str(h), int(p)) for k, h, p in data.get("c", [])]
        return sorted(cands, key=lambda c: c.priority)
    except Exception as exc:
        logger.debug("Ignored invalid signal card: %s", exc)
        return None


# ---------------------------------------------------------------------------
# 2. Dual-Stack (IPv4 + Global IPv6 + UPnP) Listener & Candidate Discovery
# ---------------------------------------------------------------------------

def get_lan_ipv4_list(include_loopback_first: bool = False) -> list[str]:
    ordered = get_all_real_lan_ips(include_loopback=False)
    if include_loopback_first:
        ordered = ["127.0.0.1"] + [ip for ip in ordered if ip != "127.0.0.1"]
    elif "127.0.0.1" not in ordered:
        ordered.append("127.0.0.1")
    return ordered


def get_global_ipv6_list() -> list[str]:
    ordered: list[str] = []
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.connect(("2606:4700:4700::1111", 80))
            primary = str(s.getsockname()[0]).split("%")[0]
            if primary and primary[0] in ("2", "3"):
                ordered.append(primary)
    except OSError as exc:
        logger.debug("Primary Global IPv6 probe skipped: %s", exc)

    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET6):
            ip = str(info[4][0]).split("%")[0]
            if ip and ip[0] in ("2", "3") and ip not in ordered:
                ordered.append(ip)
    except OSError as exc:
        logger.debug("Hostname IPv6 enumeration skipped: %s", exc)
    return ordered


async def start_dual_stack_servers(
    handler_cb: Callable[[asyncio.StreamReader, asyncio.StreamWriter], None],
    port: int = 0,
) -> tuple[list[asyncio.AbstractServer], int]:
    servers: list[asyncio.AbstractServer] = []
    sock_v4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock_v4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock_v4.bind(("", port))
    srv_v4 = await asyncio.start_server(handler_cb, sock=sock_v4)
    servers.append(srv_v4)
    bound_port = int(srv_v4.sockets[0].getsockname()[1])

    sock_v6: socket.socket | None = None
    try:
        sock_v6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        sock_v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock_v6.bind(("::", bound_port))
        srv_v6 = await asyncio.start_server(handler_cb, sock=sock_v6)
        servers.append(srv_v6)
    except OSError as exc:
        if sock_v6 is not None:
            try:
                sock_v6.close()
            except OSError as close_exc:
                logger.debug("IPv6 listener socket close ignored: %s", close_exc)
        logger.debug("IPv6 listener bind skipped on port %d: %s", bound_port, exc)

    return servers, bound_port


async def gather_local_candidates(
    bound_port: int, enable_upnp: bool = True, prefer_loopback: bool = False
) -> list[SmartCandidate]:
    cands: list[SmartCandidate] = []
    seen: set[tuple[str, str, int]] = set()

    def _add(kind: str, host: str, port: int):
        key = (kind, host, int(port))
        if key not in seen:
            seen.add(key)
            cands.append(SmartCandidate(kind, host, int(port)))

    for ip4 in get_lan_ipv4_list(include_loopback_first=prefer_loopback):
        _add("lan", ip4, bound_port)

    if not prefer_loopback:
        for ip6 in get_global_ipv6_list():
            _add("ipv6", ip6, bound_port)

    if enable_upnp and try_upnp_forward_sync is not None:
        try:
            upnp_ip = await asyncio.wait_for(
                asyncio.to_thread(try_upnp_forward_sync, bound_port),
                timeout=2.0,
            )
            if upnp_ip:
                _add("upnp", upnp_ip, bound_port)
        except Exception as exc:
            logger.debug("UPnP candidate probe skipped: %s", exc)

    if enable_upnp and probe_nat_profile is not None:
        try:
            prof = await asyncio.wait_for(
                probe_nat_profile(bind_port=bound_port, timeout=1.5),
                timeout=2.0,
            )
            if prof.public_ip:
                _add("pub", prof.public_ip, prof.public_port or bound_port)
        except Exception as exc:
            logger.debug("STUN candidate probe skipped: %s", exc)

    return sorted(cands, key=lambda c: c.priority)


# ---------------------------------------------------------------------------
# 3. Zero-Server Signaling Transport (HTTPS Pub/Sub + Split-Port UDP + Loopback)
# ---------------------------------------------------------------------------

def _https_post_signal(topic_id: str, role: str, encrypted_card: str) -> bool:
    ctx = ssl.create_default_context()
    conn = http.client.HTTPSConnection(SIGNAL_HOST, 443, timeout=3.5, context=ctx)
    try:
        body = json.dumps({"role": role, "card": encrypted_card}).encode("utf-8")
        conn.request("POST", f"/{topic_id}", body=body, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        resp.read()
        return 200 <= resp.status < 300
    except Exception as exc:
        logger.debug("HTTPS signal publish skipped: %s", exc)
        return False
    finally:
        conn.close()


def _https_poll_signal(topic_id: str, expected_role: str, sig_key: bytes) -> list[SmartCandidate] | None:
    ctx = ssl.create_default_context()
    conn = http.client.HTTPSConnection(SIGNAL_HOST, 443, timeout=3.5, context=ctx)
    try:
        conn.request("GET", f"/{topic_id}/json?poll=1&since=60s")
        resp = conn.getresponse()
        if resp.status != 200:
            return None
        raw_lines = resp.read().decode("utf-8", errors="ignore").splitlines()
        for line in reversed(raw_lines):
            if not line.strip():
                continue
            outer = json.loads(line)
            msg_str = outer.get("message", "")
            if not msg_str.startswith("{"):
                continue
            inner = json.loads(msg_str)
            if inner.get("role") == expected_role:
                cands = decrypt_signal_card(sig_key, expected_role, inner.get("card", ""))
                if cands:
                    return cands
        return None
    except Exception as exc:
        logger.debug("HTTPS signal poll skipped: %s", exc)
        return None
    finally:
        conn.close()


class _LanSignalProtocol(asyncio.DatagramProtocol):
    def __init__(
        self,
        topic_id: str,
        expected_role: str,
        sig_key: bytes,
        on_peer_cands: Callable[[list[SmartCandidate]], None],
    ):
        self.topic_id = topic_id
        self.expected_role = expected_role
        self.sig_key = sig_key
        self.on_peer_cands = on_peer_cands

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        try:
            obj = json.loads(data.decode("utf-8"))
            if obj.get("t") == self.topic_id and obj.get("r") == self.expected_role:
                cands = decrypt_signal_card(self.sig_key, self.expected_role, obj.get("c", ""))
                if cands:
                    self.on_peer_cands(cands)
        except Exception as exc:
            logger.debug("Ignored invalid LAN UDP signal packet from %s: %s", addr, exc)


def _publish_local_and_lan_signal(topic_id: str, role: str, encrypted_card: str) -> None:
    _LOCAL_SIGNAL_BUS.setdefault(topic_id, {})[role] = encrypted_card
    target_port = SIGNAL_UDP_PORT_OFFER if role == "OFFER" else SIGNAL_UDP_PORT_ANSWER
    pkt = json.dumps({"t": topic_id, "r": role, "c": encrypted_card}).encode("utf-8")
    targets = ["127.0.0.1", "255.255.255.255"]
    for local_ip in get_all_real_lan_ips(include_loopback=False):
        parts = local_ip.split(".")
        if len(parts) == 4:
            bcast = f"{parts[0]}.{parts[1]}.{parts[2]}.255"
            if bcast not in targets:
                targets.append(bcast)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            for target in targets:
                try:
                    s.sendto(pkt, (target, target_port))
                except OSError as bcast_exc:
                    logger.debug("LAN broadcast sendto %s skipped: %s", target, bcast_exc)
    except OSError as exc:
        logger.debug("Local UDP signal publish skipped: %s", exc)


def _poll_local_signal_bus(
    topic_id: str, expected_role: str, sig_key: bytes
) -> list[SmartCandidate] | None:
    card = _LOCAL_SIGNAL_BUS.get(topic_id, {}).get(expected_role)
    if not card:
        return None
    return decrypt_signal_card(sig_key, expected_role, card)


# ---------------------------------------------------------------------------
# 4. Leak-Free Happy-Eyeballs Racer + Bidirectional Role Reversal
# ---------------------------------------------------------------------------

async def _dial_and_wait_referee(
    cand: SmartCandidate,
    is_receiver_referee: bool,
    per_cand_timeout: float = PER_CAND_TIMEOUT,
    referee_lock: asyncio.Lock | None = None,
    win_state: dict[str, bool] | None = None,
    auth_token: bytes | None = None,
) -> tuple[SmartCandidate, asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(cand.host, cand.port),
        timeout=per_cand_timeout,
    )
    try:
        if is_receiver_referee:
            # Keep initial negotiation outside the lock; serialize the final commit.
            if win_state is not None and win_state.get("claimed", False):
                writer.write(LOSE_MAGIC)
                raise ConnectionError("Another socket already won on Receiver.")

            out_frame = WIN_MAGIC + (auth_token if auth_token is not None else b"")
            writer.write(out_frame)
            await asyncio.wait_for(writer.drain(), timeout=2.0)
            ack = await asyncio.wait_for(reader.readexactly(4), timeout=2.0)
            if ack != WIN_MAGIC:
                raise ConnectionError("Sender did not acknowledge role-reversal win.")

            if referee_lock is not None:
                async with referee_lock:
                    if win_state is not None and win_state.get("claimed", False):
                        if auth_token is not None:
                            writer.write(LOSE_MAGIC)
                            await asyncio.wait_for(writer.drain(), timeout=1.0)
                        raise ConnectionError("Another socket claimed win_state first.")
                    if win_state is not None:
                        win_state["claimed"] = True
                    if auth_token is not None:
                        writer.write(WIN_MAGIC)
                        await asyncio.wait_for(writer.drain(), timeout=2.0)
            elif auth_token is not None:
                writer.write(WIN_MAGIC)
                await asyncio.wait_for(writer.drain(), timeout=2.0)
            return SmartCandidate("reverse", cand.host, cand.port), reader, writer
        else:
            verdict = await asyncio.wait_for(reader.readexactly(4), timeout=2.5)
            if verdict != WIN_MAGIC:
                raise ConnectionError("Socket lost the race on receiver side.")
            reply_frame = WIN_MAGIC + (auth_token if auth_token is not None else b"")
            writer.write(reply_frame)
            await asyncio.wait_for(writer.drain(), timeout=2.0)
            if auth_token is not None:
                final_ack = await asyncio.wait_for(reader.readexactly(4), timeout=2.0)
                if final_ack != WIN_MAGIC:
                    raise ConnectionError("Socket lost final lock arbitration on receiver side.")
            return cand, reader, writer
    except Exception:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception as close_exc:
            logger.debug("Failed candidate writer close ignored: %s", close_exc)
        raise


async def race_candidates_happy_eyeballs(
    cands: list[SmartCandidate],
    is_receiver_referee: bool,
    stagger: float = RACE_STAGGER,
    per_cand_timeout: float = PER_CAND_TIMEOUT,
    referee_lock: asyncio.Lock | None = None,
    win_state: dict[str, bool] | None = None,
    auth_token: bytes | None = None,
) -> tuple[SmartCandidate, asyncio.StreamReader, asyncio.StreamWriter]:
    if not cands:
        raise ConnectionError("No candidates to race.")

    all_tasks: list[asyncio.Task] = []
    pending: set[asyncio.Task] = set()
    winner_task: asyncio.Task | None = None

    try:
        for cand in cands:
            t = asyncio.create_task(
                _dial_and_wait_referee(
                    cand,
                    is_receiver_referee,
                    per_cand_timeout,
                    referee_lock,
                    win_state,
                    auth_token=auth_token,
                )
            )
            all_tasks.append(t)
            pending.add(t)

            done, pending = await asyncio.wait(
                pending, timeout=stagger, return_when=asyncio.FIRST_COMPLETED
            )
            for d in done:
                if not d.cancelled() and d.exception() is None:
                    winner_task = d
                    return d.result()

        while pending:
            done, pending = await asyncio.wait(
                pending, return_when=asyncio.FIRST_COMPLETED
            )
            for d in done:
                if not d.cancelled() and d.exception() is None:
                    winner_task = d
                    return d.result()

        raise ConnectionError("All candidate connections failed during race.")
    finally:
        for t in all_tasks:
            if t is winner_task:
                continue
            if not t.done():
                t.cancel()
        if all_tasks:
            await asyncio.gather(*all_tasks, return_exceptions=True)
        for t in all_tasks:
            if t is winner_task:
                continue
            if t.done() and not t.cancelled() and t.exception() is None:
                try:
                    _, _, losing_writer = t.result()
                    losing_writer.close()
                    await losing_writer.wait_closed()
                except Exception as lose_exc:
                    logger.debug("Losing race socket cleanup ignored: %s", lose_exc)


# ---------------------------------------------------------------------------
# 5. High-Level Smart Receiver & Smart Sender Entrypoints + Track D Relay Fallback
# ---------------------------------------------------------------------------

async def smart_accept_receiver(
    pairing_code: str,
    listen_port: int = 0,
    timeout: float = 120.0,
    status_cb: Callable[[str], None] | None = None,
    enable_https: bool = True,
    enable_upnp: bool = True,
    override_candidates: list[SmartCandidate] | None = None,
    attempt: int = 0,
    parallel_streams: int = 1,
    relay_cfg: SmartRelayConfig | Any | None = None,
) -> tuple[asyncio.StreamReader | MultiStreamReader, asyncio.StreamWriter | MultiStreamWriter, str]:
    """
    Receiver side:
    Supports single-stream (`parallel_streams=1`), Track B parallel multi-socket
    striping (`parallel_streams=4`), and Track D Blind Relay fallback if direct paths fail.
    """
    log = status_cb or (lambda msg: print(f"[Smart-WAN Receiver] {msg}"))
    topic_id, sig_key = derive_signaling_secrets(pairing_code, attempt=attempt)
    bundle_token = derive_bundle_token(sig_key)
    election_token = derive_election_token(sig_key)

    win_lock = asyncio.Lock()
    win_state = {"claimed": False}
    sub_map: dict[int, tuple[asyncio.StreamReader, asyncio.StreamWriter]] = {}
    claimed_sids: set[int] = set()
    sub_cond = asyncio.Condition()

    winner_fut: asyncio.Future[
        tuple[asyncio.StreamReader, asyncio.StreamWriter, str, bool, str, int]
    ] = asyncio.get_running_loop().create_future()

    async def _on_inbound_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        # P0 Fix: Never hold `win_lock` during socket I/O, and require `election_token` proof
        if not win_state["claimed"] and not winner_fut.done():
            try:
                writer.write(WIN_MAGIC)
                await asyncio.wait_for(writer.drain(), timeout=2.0)
                hdr = await asyncio.wait_for(reader.readexactly(20), timeout=2.0)
                ack, client_tok = hdr[:4], hdr[4:20]
                if ack == WIN_MAGIC and hmac.compare_digest(client_tok, election_token):
                    async with win_lock:
                        if not win_state["claimed"] and not winner_fut.done():
                            win_state["claimed"] = True
                            writer.write(WIN_MAGIC)
                            await asyncio.wait_for(writer.drain(), timeout=2.0)
                            peer = writer.get_extra_info("peername")
                            peer_ip = str(peer[0]) if peer else ""
                            if ":" in peer_ip and not peer_ip.startswith("::ffff:"):
                                label = PATH_LABELS["ipv6"]
                            elif peer_ip.startswith(("192.168.", "10.", "172.", "127.", "::ffff:127.")):
                                label = PATH_LABELS["lan"]
                            else:
                                label = PATH_LABELS["upnp"]
                            winner_fut.set_result((reader, writer, label, False, "", 0))
                            return
                        writer.write(LOSE_MAGIC)
                        await asyncio.wait_for(writer.drain(), timeout=1.0)
            except Exception as in_exc:
                logger.debug("Inbound referee handshake failed: %s", in_exc)
            writer.close()
            return

        if parallel_streams > 1 and win_state["claimed"]:
            try:
                writer.write(SUB_MAGIC)
                await asyncio.wait_for(writer.drain(), timeout=1.5)
                auth = await asyncio.wait_for(reader.readexactly(17), timeout=1.5)
                tok, sid = auth[:16], auth[16]
                if hmac.compare_digest(tok, bundle_token) and 1 <= sid < parallel_streams:
                    async with sub_cond:
                        if sid in claimed_sids:
                            writer.write(LOSE_MAGIC)
                            await asyncio.wait_for(writer.drain(), timeout=1.0)
                            writer.close()
                            return
                        claimed_sids.add(sid)
                    try:
                        writer.write(WIN_MAGIC)
                        await asyncio.wait_for(writer.drain(), timeout=1.5)
                    except Exception:
                        async with sub_cond:
                            claimed_sids.discard(sid)
                        raise
                    async with sub_cond:
                        sub_map[sid] = (reader, writer)
                        sub_cond.notify_all()
                    return
            except Exception as sub_exc:
                logger.debug("Inbound sub-stream handshake rejected: %s", sub_exc)
        else:
            try:
                writer.write(LOSE_MAGIC)
            except Exception as lose_exc:
                logger.debug("Inbound lose write skipped: %s", lose_exc)
        writer.close()

    servers, bound_port = await start_dual_stack_servers(_on_inbound_client, listen_port)
    prefer_local = not enable_https and not enable_upnp
    cands = (
        list(override_candidates)
        if override_candidates is not None
        else await gather_local_candidates(
            bound_port, enable_upnp=enable_upnp, prefer_loopback=prefer_local
        )
    )
    offer_card = encrypt_signal_card(sig_key, "OFFER", cands)

    summary = ", ".join(f"{c.kind}:{c.host}:{c.port}" for c in cands)
    log(f"Listening on port {bound_port} (attempt #{attempt}) | Candidates: [{summary}]")

    sender_cands_event = asyncio.Event()
    discovered_sender_cands: list[SmartCandidate] = []

    def _on_sender_cands(sc: list[SmartCandidate]):
        if not sender_cands_event.is_set():
            discovered_sender_cands.extend(sc)
            sender_cands_event.set()

    loop = asyncio.get_running_loop()
    udp_transport = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("", SIGNAL_UDP_PORT_ANSWER))
        udp_transport, _ = await loop.create_datagram_endpoint(
            lambda: _LanSignalProtocol(topic_id, "ANSWER", sig_key, _on_sender_cands),
            sock=sock,
        )
    except OSError as udp_exc:
        logger.debug("Receiver UDP signaling bind skipped: %s", udp_exc)

    async def _run_reverse_race():
        await asyncio.sleep(ROLE_REVERSAL_HEADSTART)
        if winner_fut.done():
            return
        log("Launching Role-Reversal outbound race to Sender...")
        try:
            win_cand, r, w = await race_candidates_happy_eyeballs(
                discovered_sender_cands,
                is_receiver_referee=True,
                referee_lock=win_lock,
                win_state=win_state,
                auth_token=election_token,
            )
            if not winner_fut.done():
                winner_fut.set_result(
                    (
                        r,
                        w,
                        PATH_LABELS.get(win_cand.kind, PATH_LABELS["reverse"]),
                        True,
                        win_cand.host,
                        win_cand.port,
                    )
                )
            else:
                w.close()
        except Exception as rev_exc:
            logger.debug("Receiver role-reversal race did not win: %s", rev_exc)

    async def _run_relay_fallback():
        if relay_cfg is None:
            return
        # P2 Fix: Wait 4.5s on live WAN (enable_https=True) so direct paths win first
        delay = RELAY_WAN_FALLBACK_DELAY if enable_https else RELAY_FALLBACK_DELAY
        await asyncio.sleep(delay)
        if winner_fut.done() or win_state["claimed"]:
            return
        room_id = derive_relay_room_id(pairing_code, sig_key=sig_key)
        log(f"Direct paths stalled; falling back to Blind Relay room {room_id[:6]}…")
        try:
            r, w = await open_relay_stream(relay_cfg, room_id, role="listen")
            async with win_lock:
                if not win_state["claimed"] and not winner_fut.done():
                    win_state["claimed"] = True
                    winner_fut.set_result((r, w, PATH_LABELS["relay"], False, "", 0))
                else:
                    w.close()
        except Exception as rel_exc:
            logger.debug("Receiver auto-relay fallback attempt failed: %s", rel_exc)

    reverse_task: asyncio.Task | None = None
    relay_task: asyncio.Task | None = (
        asyncio.create_task(_run_relay_fallback()) if relay_cfg is not None else None
    )

    async def _signaling_loop():
        nonlocal reverse_task
        last_https_post = 0.0
        https_interval = 3.5
        while not winner_fut.done():
            _publish_local_and_lan_signal(topic_id, "OFFER", offer_card)
            if not sender_cands_event.is_set():
                local_ans = _poll_local_signal_bus(topic_id, "ANSWER", sig_key)
                if local_ans:
                    _on_sender_cands(local_ans)

            now = time.monotonic()
            if (
                enable_https
                and not sender_cands_event.is_set()
                and now - last_https_post >= https_interval
            ):
                await asyncio.to_thread(_https_post_signal, topic_id, "OFFER", offer_card)
                last_https_post = now
                https_interval = min(10.0, https_interval * 1.5)
                if not sender_cands_event.is_set():
                    polled = await asyncio.to_thread(
                        _https_poll_signal, topic_id, "ANSWER", sig_key
                    )
                    if polled:
                        _on_sender_cands(polled)

            if sender_cands_event.is_set() and reverse_task is None:
                reverse_task = asyncio.create_task(_run_reverse_race())

            await asyncio.sleep(0.10)

    sig_task = asyncio.create_task(_signaling_loop())
    try:
        prim_r, prim_w, label, is_dialer, win_host, win_port = await asyncio.wait_for(
            winner_fut, timeout=timeout
        )
        if parallel_streams > 1 and label != PATH_LABELS["relay"]:
            if is_dialer:
                final_r, final_w, n_str = await _dial_sub_streams_and_negotiate(
                    prim_r, prim_w, win_host, win_port, bundle_token, parallel_streams, True
                )
            else:
                final_r, final_w, n_str = await _accept_sub_streams_and_negotiate(
                    prim_r, prim_w, sub_map, sub_cond, parallel_streams
                )
            label = f"{label} [{n_str}x Multi-Stream]"
        else:
            final_r, final_w = prim_r, prim_w

        log(f"Connected successfully via: {label}")
        return final_r, final_w, label
    finally:
        sig_task.cancel()
        if reverse_task is not None:
            reverse_task.cancel()
            await asyncio.gather(reverse_task, return_exceptions=True)
        if relay_task is not None:
            relay_task.cancel()
            await asyncio.gather(relay_task, return_exceptions=True)
        await asyncio.gather(sig_task, return_exceptions=True)
        _LOCAL_SIGNAL_BUS.get(topic_id, {}).pop("OFFER", None)
        if udp_transport is not None:
            udp_transport.close()
        for _, extra_w in sub_map.values():
            extra_w.close()
        for srv in servers:
            srv.close()


async def smart_connect_sender(
    pairing_code: str,
    timeout: float = 45.0,
    status_cb: Callable[[str], None] | None = None,
    enable_https: bool = True,
    enable_upnp: bool = True,
    override_candidates: list[SmartCandidate] | None = None,
    attempt: int = 0,
    parallel_streams: int = 1,
    relay_cfg: SmartRelayConfig | Any | None = None,
) -> tuple[asyncio.StreamReader | MultiStreamReader, asyncio.StreamWriter | MultiStreamWriter, str]:
    """
    Sender side:
    Races Receiver direct candidates, accepts Role-Reversal connections, and falls
    back automatically to Track D Blind Relay if direct paths cannot connect.
    """
    log = status_cb or (lambda msg: print(f"[Smart-WAN Sender] {msg}"))
    topic_id, sig_key = derive_signaling_secrets(pairing_code, attempt=attempt)
    bundle_token = derive_bundle_token(sig_key)
    election_token = derive_election_token(sig_key)

    win_lock = asyncio.Lock()
    win_state = {"claimed": False}
    sub_map: dict[int, tuple[asyncio.StreamReader, asyncio.StreamWriter]] = {}
    claimed_sids: set[int] = set()
    sub_cond = asyncio.Condition()

    winner_fut: asyncio.Future[
        tuple[asyncio.StreamReader, asyncio.StreamWriter, str, bool, str, int]
    ] = asyncio.get_running_loop().create_future()

    async def _on_reverse_inbound(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            verdict = await asyncio.wait_for(reader.readexactly(4), timeout=2.5)
            if verdict == WIN_MAGIC:
                # P0 Fix: Read and verify 16-byte election_token outside win_lock
                client_tok = await asyncio.wait_for(reader.readexactly(16), timeout=2.0)
                if hmac.compare_digest(client_tok, election_token):
                    if win_state["claimed"] or winner_fut.done():
                        writer.write(LOSE_MAGIC)
                        await asyncio.wait_for(writer.drain(), timeout=1.0)
                    else:
                        writer.write(WIN_MAGIC)
                        await asyncio.wait_for(writer.drain(), timeout=2.0)
                        final_commit = await asyncio.wait_for(reader.readexactly(4), timeout=2.0)
                        if final_commit == WIN_MAGIC:
                            async with win_lock:
                                if not win_state["claimed"] and not winner_fut.done():
                                    win_state["claimed"] = True
                                    winner_fut.set_result(
                                        (reader, writer, PATH_LABELS["reverse"], False, "", 0)
                                    )
                                    return
            elif verdict == SUB_MAGIC and parallel_streams > 1:
                auth = await asyncio.wait_for(reader.readexactly(17), timeout=1.5)
                tok, sid = auth[:16], auth[16]
                if hmac.compare_digest(tok, bundle_token) and 1 <= sid < parallel_streams:
                    async with sub_cond:
                        if sid in claimed_sids:
                            writer.write(LOSE_MAGIC)
                            await asyncio.wait_for(writer.drain(), timeout=1.0)
                            writer.close()
                            return
                        claimed_sids.add(sid)
                    try:
                        writer.write(WIN_MAGIC)
                        await asyncio.wait_for(writer.drain(), timeout=1.5)
                    except Exception:
                        async with sub_cond:
                            claimed_sids.discard(sid)
                        raise
                    async with sub_cond:
                        sub_map[sid] = (reader, writer)
                        sub_cond.notify_all()
                    return
        except Exception as rev_in_exc:
            logger.debug("Reverse inbound check failed: %s", rev_in_exc)
        writer.close()

    servers, bound_port = await start_dual_stack_servers(_on_reverse_inbound, 0)
    prefer_local = not enable_https and not enable_upnp
    my_cands = (
        list(override_candidates)
        if override_candidates is not None
        else await gather_local_candidates(
            bound_port, enable_upnp=enable_upnp, prefer_loopback=prefer_local
        )
    )
    answer_card = encrypt_signal_card(sig_key, "ANSWER", my_cands)

    recv_cands_event = asyncio.Event()
    discovered_recv_cands: list[SmartCandidate] = []

    def _on_recv_cands(rc: list[SmartCandidate]):
        if not recv_cands_event.is_set():
            discovered_recv_cands.extend(rc)
            recv_cands_event.set()

    loop = asyncio.get_running_loop()
    udp_transport = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("", SIGNAL_UDP_PORT_OFFER))
        udp_transport, _ = await loop.create_datagram_endpoint(
            lambda: _LanSignalProtocol(topic_id, "OFFER", sig_key, _on_recv_cands),
            sock=sock,
        )
    except OSError as udp_exc:
        logger.debug("Sender UDP signaling bind skipped: %s", udp_exc)

    async def _run_forward_race():
        summary = ", ".join(f"{c.kind}:{c.host}:{c.port}" for c in discovered_recv_cands)
        log(f"Discovered Receiver candidates (attempt #{attempt}): [{summary}] -> Racing now!")
        try:
            win_cand, r, w = await race_candidates_happy_eyeballs(
                discovered_recv_cands,
                is_receiver_referee=False,
                auth_token=election_token,
            )
            async with win_lock:
                if not win_state["claimed"] and not winner_fut.done():
                    win_state["claimed"] = True
                    winner_fut.set_result(
                        (
                            r,
                            w,
                            PATH_LABELS.get(win_cand.kind, win_cand.kind),
                            True,
                            win_cand.host,
                            win_cand.port,
                        )
                    )
                else:
                    w.close()
        except Exception as race_exc:
            logger.debug("Initial forward candidate race failed (waiting for Role-Reversal): %s", race_exc)

    async def _run_relay_fallback():
        if relay_cfg is None:
            return
        delay = RELAY_WAN_FALLBACK_DELAY if enable_https else RELAY_FALLBACK_DELAY
        await asyncio.sleep(delay)
        if winner_fut.done() or win_state["claimed"]:
            return
        room_id = derive_relay_room_id(pairing_code, sig_key=sig_key)
        log(f"Direct connection timed out; falling back to Blind Relay room {room_id[:6]}…")
        try:
            r, w = await open_relay_stream(relay_cfg, room_id, role="dial")
            async with win_lock:
                if not win_state["claimed"] and not winner_fut.done():
                    win_state["claimed"] = True
                    winner_fut.set_result((r, w, PATH_LABELS["relay"], False, "", 0))
                else:
                    w.close()
        except Exception as rel_exc:
            logger.debug("Sender auto-relay fallback attempt failed: %s", rel_exc)

    forward_race_task: asyncio.Task | None = None
    relay_task: asyncio.Task | None = (
        asyncio.create_task(_run_relay_fallback()) if relay_cfg is not None else None
    )

    async def _orchestrate():
        nonlocal forward_race_task
        last_https_post = 0.0
        https_interval = 3.5
        while not winner_fut.done():
            _publish_local_and_lan_signal(topic_id, "ANSWER", answer_card)
            if not recv_cands_event.is_set():
                local_off = _poll_local_signal_bus(topic_id, "OFFER", sig_key)
                if local_off:
                    _on_recv_cands(local_off)

            now = time.monotonic()
            if (
                enable_https
                and not recv_cands_event.is_set()
                and now - last_https_post >= https_interval
            ):
                await asyncio.to_thread(_https_post_signal, topic_id, "ANSWER", answer_card)
                last_https_post = now
                https_interval = min(10.0, https_interval * 1.5)
                if not recv_cands_event.is_set():
                    polled = await asyncio.to_thread(
                        _https_poll_signal, topic_id, "OFFER", sig_key
                    )
                    if polled:
                        _on_recv_cands(polled)

            if recv_cands_event.is_set() and forward_race_task is None:
                forward_race_task = asyncio.create_task(_run_forward_race())

            await asyncio.sleep(0.10)

    orch_task = asyncio.create_task(_orchestrate())
    try:
        prim_r, prim_w, label, is_dialer, win_host, win_port = await asyncio.wait_for(
            winner_fut, timeout=timeout
        )
        if parallel_streams > 1 and label != PATH_LABELS["relay"]:
            if is_dialer:
                final_r, final_w, n_str = await _dial_sub_streams_and_negotiate(
                    prim_r, prim_w, win_host, win_port, bundle_token, parallel_streams, False
                )
            else:
                final_r, final_w, n_str = await _accept_sub_streams_and_negotiate(
                    prim_r, prim_w, sub_map, sub_cond, parallel_streams
                )
            label = f"{label} [{n_str}x Multi-Stream]"
        else:
            final_r, final_w = prim_r, prim_w

        log(f"Connected successfully via: {label}")
        return final_r, final_w, label
    finally:
        orch_task.cancel()
        if forward_race_task is not None:
            forward_race_task.cancel()
            await asyncio.gather(forward_race_task, return_exceptions=True)
        if relay_task is not None:
            relay_task.cancel()
            await asyncio.gather(relay_task, return_exceptions=True)
        await asyncio.gather(orch_task, return_exceptions=True)
        _LOCAL_SIGNAL_BUS.get(topic_id, {}).pop("ANSWER", None)
        if udp_transport is not None:
            udp_transport.close()
        for _, extra_w in sub_map.values():
            extra_w.close()
        for srv in servers:
            srv.close()


# ---------------------------------------------------------------------------
# 6. Track A + Track B + Track D Integration with Protocol v2
# ---------------------------------------------------------------------------

async def smart_send_file(
    filepath: str,
    pairing_code: str,
    auto_confirm_sas: bool = False,
    max_auto_reconnects: int = 5,
    reconnect_delay: float = 0.20,
    enable_https: bool = True,
    enable_upnp: bool = True,
    parallel_streams: int = 4,
    relay_cfg: SmartRelayConfig | Any | None = None,
    status_cb: Callable[[str], None] | None = None,
    override_candidates_per_attempt: dict[int, list[SmartCandidate]] | None = None,
    stream_wrapper_per_attempt: dict[
        int,
        Callable[
            [asyncio.StreamReader | MultiStreamReader, asyncio.StreamWriter | MultiStreamWriter],
            tuple[asyncio.StreamReader | MultiStreamReader, asyncio.StreamWriter | MultiStreamWriter],
        ],
    ]
    | None = None,
) -> list[str]:
    from .protocol import send_file_session

    log = status_cb or (lambda msg: print(f"[Smart-WAN Auto-Heal Sender] {msg}"))
    winning_paths: list[str] = []

    for attempt in range(max_auto_reconnects + 1):
        override = (
            override_candidates_per_attempt.get(attempt)
            if override_candidates_per_attempt
            else None
        )
        try:
            reader, writer, label = await smart_connect_sender(
                pairing_code,
                status_cb=status_cb,
                enable_https=enable_https,
                enable_upnp=enable_upnp,
                override_candidates=override,
                attempt=attempt,
                parallel_streams=parallel_streams,
                relay_cfg=relay_cfg,
            )
            winning_paths.append(label)

            peer = writer.get_extra_info("peername")
            peer_host = str(peer[0]) if peer else "127.0.0.1"
            peer_port = int(peer[1]) if peer and len(peer) > 1 else 0

            if stream_wrapper_per_attempt and attempt in stream_wrapper_per_attempt:
                reader, writer = stream_wrapper_per_attempt[attempt](reader, writer)

            log(f"Attempt #{attempt} active over {label} ({peer_host}:{peer_port})")
            await send_file_session(
                host=peer_host,
                port=peer_port,
                filepath=filepath,
                pairing_code=pairing_code,
                auto_confirm_sas=auto_confirm_sas,
                stream=(reader, writer),
            )
            return winning_paths
        except (
            ConnectionError,
            asyncio.IncompleteReadError,
            asyncio.TimeoutError,
            TimeoutError,
            OSError,
        ) as exc:
            if attempt >= max_auto_reconnects:
                log(f"Transfer failed after {attempt + 1} attempts: {exc}")
                raise
            log(
                f"Connection dropped mid-transfer ({type(exc).__name__}: {exc}). "
                f"Self-healing auto-reconnect #{attempt + 1}/{max_auto_reconnects}..."
            )
            await asyncio.sleep(reconnect_delay)

    return winning_paths


async def smart_receive_file(
    pairing_code: str,
    save_dir: str = "./downloads",
    auto_confirm_sas: bool = False,
    max_auto_reconnects: int = 5,
    reconnect_delay: float = 0.15,
    enable_https: bool = True,
    enable_upnp: bool = True,
    parallel_streams: int = 4,
    relay_cfg: SmartRelayConfig | Any | None = None,
    status_cb: Callable[[str], None] | None = None,
    override_candidates_per_attempt: dict[int, list[SmartCandidate]] | None = None,
) -> list[str]:
    from .protocol import handle_receiver_session

    log = status_cb or (lambda msg: print(f"[Smart-WAN Auto-Heal Receiver] {msg}"))
    os.makedirs(save_dir, exist_ok=True)
    done_ev = asyncio.Event()
    winning_paths: list[str] = []

    for attempt in range(max_auto_reconnects + 1):
        override = (
            override_candidates_per_attempt.get(attempt)
            if override_candidates_per_attempt
            else None
        )
        try:
            reader, writer, label = await smart_accept_receiver(
                pairing_code,
                status_cb=status_cb,
                enable_https=enable_https,
                enable_upnp=enable_upnp,
                override_candidates=override,
                attempt=attempt,
                parallel_streams=parallel_streams,
                relay_cfg=relay_cfg,
            )
            winning_paths.append(label)
            log(f"Attempt #{attempt} receiving over {label}")

            await handle_receiver_session(
                reader, writer, pairing_code, save_dir, auto_confirm_sas, done_ev
            )
            if done_ev.is_set():
                return winning_paths
        except (
            ConnectionError,
            asyncio.IncompleteReadError,
            asyncio.TimeoutError,
            TimeoutError,
            OSError,
        ) as exc:
            if attempt >= max_auto_reconnects:
                raise
            log(f"Receiver connection interrupted ({type(exc).__name__}); waiting to resume...")

        if attempt >= max_auto_reconnects:
            raise ConnectionError(
                f"Receiver transfer incomplete after {attempt + 1} auto-reconnect attempts."
            )
        log(
            f"Connection dropped before EOF (.part saved). "
            f"Waiting for sender auto-reconnect #{attempt + 1}/{max_auto_reconnects}..."
        )
        await asyncio.sleep(reconnect_delay)

    return winning_paths


if __name__ == "__main__":
    from .security import generate_pairing_code

    if len(sys.argv) < 2:
        print("Usage:")
        print("  python -m P2Sfer.smart_wan receive")
        print("  python -m P2Sfer.smart_wan send <file_or_folder> <5-word-code>")
        sys.exit(1)

    mode = sys.argv[1].lower()
    if mode == "receive":
        code = sys.argv[2] if len(sys.argv) >= 3 else generate_pairing_code()
        print("=" * 64)
        print("  SMART ZERO-CONFIG RECEIVER (4x Multi-Stream + Auto-Heal + CGNAT)")
        print(f"  Pairing Code (5 words only):  {code}")
        print("=" * 64)
        asyncio.run(smart_receive_file(code, "./downloads", auto_confirm_sas=True))
    elif mode == "send":
        if len(sys.argv) < 4:
            print("Usage: python -m P2Sfer.smart_wan send <file_or_folder> <5-word-code>")
            sys.exit(1)
        target_path = sys.argv[2]
        code = sys.argv[3]
        asyncio.run(smart_send_file(target_path, code, auto_confirm_sas=True))