"""Step 5B: blind TCP/TLS rendezvous relay + WAN client connector (stdlib only).

The relay pairs two peers by an independent random room id and then pipes raw bytes between them.
Everything after the pairing signal is the unchanged Protocol v2 stream (SPAKE2 + AES-256-GCM), so
the relay never sees the pairing code, keys or plaintext.

Run a relay on any VPS (this file has no package-relative imports, so it can be copied alone):

    python relay.py --cert cert.pem --key key.pem [--token SECRET]
    python -m P2Sfer.relay ...        # when the full package is installed

Self-signed certificate for a bare IP (clients then pin the printed SHA-256 fingerprint):

    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \\
        -keyout key.pem -out cert.pem -days 825 -subj "/CN=p2p-relay"

Relay wire protocol v1 (before pairing; frames are 2-byte big-endian length + JSON, <= 1 KiB):
    relay -> peer : {"v":1,"nonce":<hex>,"auth":<bool>}
    peer  -> relay: {"v":1,"op":"listen"|"dial","room":<32 hex>,"mac":<hex>}   mac = HMAC-SHA256(token,
                    "nonce|op|room"); the token itself is never sent
    relay -> peer : {"status":"WAITING"} (optional), then {"status":"PAIRED","self_addr":[ip,port]},
                    or {"status":"TIMEOUT"} / {"status":"ERROR","reason":...}
After PAIRED both sides speak raw bytes. self_addr is the caller's OWN address as the relay saw it
(STUN-like, reserved for future direct-connect work); the other peer's address is never disclosed.
"""

import re
import ssl
import json
import time
import hmac
import socket
import asyncio
import hashlib
import logging
import secrets
import argparse
import os
import sys
from dataclasses import dataclass

logger = logging.getLogger("P2Sfer.relay")

RELAY_PROTO = 1
DEFAULT_RELAY_PORT = 9443
# Cap pre-authentication hello frames before allocating or decoding their payloads.
MAX_HELLO_BYTES = 1024
HELLO_TIMEOUT = 10.0
PRE_PAIR_TIMEOUT = 300.0       # how long a registered peer may wait for its partner
IDLE_TIMEOUT = 660.0           # post-pairing inactivity (both directions); >= delta READY wait + 60 s
COPY_BUF = 64 * 1024
DEFAULT_MAX_ROOMS = 1000
DEFAULT_MAX_CONNS_PER_IP = 8
DEFAULT_MAX_SESSION_BYTES = 150 * 1024 ** 3   # per direction; above the 120 GiB file cap + framing
AUTH_FAIL_LIMIT = 5
AUTH_BLOCK_SECONDS = 60.0

ROOM_RE = re.compile(r"[0-9a-f]{32}")
_TICKET_RE = re.compile(r"([0-9a-f]{32}):(.+)", re.DOTALL)


class RelayError(Exception):
    """Relay refused or broke the rendezvous (retriable unless a subclass says otherwise)."""


class RelayAuthError(RelayError):
    """Missing/invalid relay access token (not retriable)."""


class RelayPinError(RelayError):
    """TLS certificate did not verify / match the pinned fingerprint (not retriable)."""


class RelayTimeout(RelayError):
    """No partner arrived before the relay's pre-pairing timeout."""


# --------------------------------------------------------------------------- helpers

def new_room_id() -> str:
    """Independent random 128-bit room id (never derived from the pairing code)."""
    return secrets.token_hex(16)


def make_ticket(room: str, code: str) -> str:
    return f"{room}:{code}"


def split_ticket(text: str) -> tuple[str | None, str]:
    """'<32hex>:<code>' -> (room, code); anything else -> (None, text) unchanged."""
    m = _TICKET_RE.fullmatch(text.strip())
    if m:
        return m.group(1), m.group(2)
    return None, text


def normalize_fingerprint(fp: str) -> str:
    cleaned = re.sub(r"[\s:]", "", fp).lower()
    if not re.fullmatch(r"[0-9a-f]{64}", cleaned):
        raise ValueError("Relay fingerprint must be a SHA-256 hex digest (64 hex chars, ':' allowed).")
    return cleaned


def parse_relay_address(addr: str, default_port: int = DEFAULT_RELAY_PORT) -> tuple[str, int]:
    """'host', 'host:port', '[v6]:port' -> (host, port)."""
    addr = addr.strip()
    if not addr:
        raise ValueError("Empty relay address.")
    if addr.startswith("["):
        host, _, rest = addr[1:].partition("]")
        port = int(rest[1:]) if rest.startswith(":") and rest[1:] else default_port
        return host, port
    if addr.count(":") == 1:
        host, _, port_s = addr.partition(":")
        return host, int(port_s)
    return addr, default_port


@dataclass(frozen=True)
class RelayConfig:
    host: str
    port: int = DEFAULT_RELAY_PORT
    token: str | None = None
    fingerprint: str | None = None   # normalized sha256 hex of the relay's TLS certificate (DER)
    tls: bool = True


def make_relay_config(
    address: str,
    token: str | None = None,
    fingerprint: str | None = None,
    insecure: bool = False,
) -> RelayConfig:
    host, port = parse_relay_address(address)
    return RelayConfig(
        host=host,
        port=port,
        token=token or None,
        fingerprint=normalize_fingerprint(fingerprint) if fingerprint else None,
        tls=not insecure,
    )


def _mac(token: str, nonce: str, op: str, room: str) -> str:
    return hmac.new(token.encode("utf-8"), f"{nonce}|{op}|{room}".encode("utf-8"), hashlib.sha256).hexdigest()


def _frame(obj: dict) -> bytes:
    payload = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return len(payload).to_bytes(2, "big") + payload


async def _read_frame(reader: asyncio.StreamReader, timeout: float | None) -> dict:
    hdr = await asyncio.wait_for(reader.readexactly(2), timeout)
    n = int.from_bytes(hdr, "big")
    if n == 0 or n > MAX_HELLO_BYTES:
        raise RelayError(f"Relay frame length {n} out of bounds.")
    body = await asyncio.wait_for(reader.readexactly(n), timeout)
    obj = json.loads(body.decode("utf-8"))
    if not isinstance(obj, dict):
        raise RelayError("Relay frame is not a JSON object.")
    return obj


async def _send(writer: asyncio.StreamWriter, obj: dict, timeout: float = 10.0):
    writer.write(_frame(obj))
    await asyncio.wait_for(writer.drain(), timeout)


async def _close(writer: asyncio.StreamWriter):
    try:
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), 5.0)
    except Exception as exc:  # peer already gone / TLS shutdown stall
        logger.debug("close ignored: %s", exc)


def _set_keepalive(writer: asyncio.StreamWriter, idle: int = 30, interval: int = 10, count: int = 6):
    """Keep NAT/CGNAT mappings and half-open detection alive on long idle phases (e.g. delta hashing)."""
    sock = writer.get_extra_info("socket")
    if sock is None:
        return
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if hasattr(socket, "TCP_KEEPIDLE"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, idle)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, interval)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, count)
        elif hasattr(socket, "SIO_KEEPALIVE_VALS") and hasattr(sock, "ioctl"):
            sock.ioctl(socket.SIO_KEEPALIVE_VALS, (1, idle * 1000, interval * 1000))
        elif hasattr(socket, "TCP_KEEPALIVE"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPALIVE, idle)
    except OSError as exc:
        logger.debug("keepalive tuning skipped: %s", exc)


# --------------------------------------------------------------------------- relay server

class _Waiter:
    __slots__ = ("role", "reader", "writer", "addr", "paired", "ready", "done")

    def __init__(self, role, reader, writer, addr):
        self.role = role
        self.reader = reader
        self.writer = writer
        self.addr = addr
        self.paired: asyncio.Future = asyncio.get_running_loop().create_future()  # "paired" | "replaced"
        self.ready = asyncio.Event()   # waiter has released its reader; pumps may start
        self.done = asyncio.Event()    # session finished; waiter handler may return


class _Session:
    __slots__ = ("last", "total")

    def __init__(self):
        self.last = time.monotonic()
        self.total = {"up": 0, "down": 0}

    def touch(self):
        self.last = time.monotonic()


class _CapExceeded(Exception):
    pass


class RelayServer:
    def __init__(
        self,
        token: str | None = None,
        max_rooms: int = DEFAULT_MAX_ROOMS,
        max_conns_per_ip: int = DEFAULT_MAX_CONNS_PER_IP,
        pre_pair_timeout: float = PRE_PAIR_TIMEOUT,
        idle_timeout: float = IDLE_TIMEOUT,
        hello_timeout: float = HELLO_TIMEOUT,
        max_session_bytes: int = DEFAULT_MAX_SESSION_BYTES,
    ):
        self.token = token or None
        self.max_rooms = max_rooms
        self.max_conns_per_ip = max_conns_per_ip
        self.pre_pair_timeout = pre_pair_timeout
        self.idle_timeout = idle_timeout
        self.hello_timeout = hello_timeout
        self.max_session_bytes = max_session_bytes
        self._rooms: dict[str, _Waiter] = {}
        self._active = 0
        self._ip_conns: dict[str, int] = {}
        self._fails: dict[str, list] = {}   # ip -> [count, blocked_until, last_seen]

    # ---- abuse bookkeeping
    def _prune_fails(self, now: float):
        if len(self._fails) <= 1024:
            return
        stale = [
            ip for ip, rec in self._fails.items()
            if rec[1] <= now and (now - rec[2]) > AUTH_BLOCK_SECONDS
        ]
        for ip in stale:
            self._fails.pop(ip, None)

    def _is_blocked(self, ip: str) -> bool:
        now = time.monotonic()
        rec = self._fails.get(ip)
        if not rec:
            return False
        if rec[1] > now:
            return True
        if (now - rec[2]) > AUTH_BLOCK_SECONDS:
            self._fails.pop(ip, None)
        return False

    def _record_fail(self, ip: str):
        now = time.monotonic()
        self._prune_fails(now)
        rec = self._fails.setdefault(ip, [0, 0.0, now])
        rec[2] = now
        rec[0] += 1
        if rec[0] >= AUTH_FAIL_LIMIT:
            rec[0] = 0
            rec[1] = now + AUTH_BLOCK_SECONDS

    async def _send_error(self, writer, reason: str):
        try:
            await _send(writer, {"status": "ERROR", "reason": reason})
        except Exception as exc:
            logger.debug("error frame not delivered: %s", exc)

    # ---- connection entry point (asyncio.start_server callback)
    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        peer = writer.get_extra_info("peername")
        ip = peer[0] if peer else "unknown"
        if self._is_blocked(ip):
            await _close(writer)
            return
        if self._ip_conns.get(ip, 0) >= self.max_conns_per_ip:
            await self._send_error(writer, "BUSY")
            await _close(writer)
            return
        self._ip_conns[ip] = self._ip_conns.get(ip, 0) + 1
        try:
            await self._handle_inner(reader, writer, ip, peer)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.debug("relay connection from %s ended: %r", ip, exc)
        finally:
            left = self._ip_conns.get(ip, 1) - 1
            if left > 0:
                self._ip_conns[ip] = left
            else:
                self._ip_conns.pop(ip, None)
            await _close(writer)

    async def _handle_inner(self, reader, writer, ip: str, peer):
        _set_keepalive(writer)
        nonce = secrets.token_hex(16)
        await _send(writer, {"v": RELAY_PROTO, "nonce": nonce, "auth": self.token is not None})
        try:
            hello = await _read_frame(reader, self.hello_timeout)
        except (RelayError, asyncio.IncompleteReadError, asyncio.TimeoutError, TimeoutError, ValueError):
            self._record_fail(ip)
            return

        op, room = hello.get("op"), hello.get("room")
        if (
            hello.get("v") != RELAY_PROTO
            or op not in ("listen", "dial")
            or not isinstance(room, str)
            or not ROOM_RE.fullmatch(room)
        ):
            self._record_fail(ip)
            await self._send_error(writer, "BAD_HELLO")
            return

        if self.token is not None:
            given = hello.get("mac")
            expected = _mac(self.token, nonce, op, room)
            if not isinstance(given, str) or not hmac.compare_digest(
                expected.encode("ascii"), given.encode("utf-8", "replace")
            ):
                self._record_fail(ip)
                await self._send_error(writer, "AUTH")
                return
        rec = self._fails.get(ip)
        if rec:
            rec[0] = 0

        if room not in self._rooms and len(self._rooms) + self._active >= self.max_rooms:
            await self._send_error(writer, "BUSY")
            return

        existing = self._rooms.get(room)
        if existing is not None and existing.role != op:
            await self._pair(room, existing, reader, writer, peer)
            return
        if existing is not None:
            # same role again: the newest registration wins (stale half-open waiter after a drop)
            self._rooms.pop(room, None)
            if not existing.paired.done():
                existing.paired.set_result("replaced")
        await self._wait(room, op, reader, writer, peer)

    # ---- first arrival: register and wait for the partner
    async def _wait(self, room: str, role: str, reader, writer, peer):
        w = _Waiter(role, reader, writer, peer)
        self._rooms[room] = w
        eof = None
        try:
            await _send(writer, {"status": "WAITING"})
            eof = asyncio.ensure_future(reader.read(1))   # notices a waiter that hung up
            await asyncio.wait({w.paired, eof}, timeout=self.pre_pair_timeout, return_when=asyncio.FIRST_COMPLETED)
            if self._rooms.get(room) is w and not w.paired.done():
                del self._rooms[room]   # synchronous: nobody can pair with a dead/timed-out waiter
            if w.paired.done():
                await _cancel(eof)
                if w.paired.result() == "paired":
                    w.ready.set()
                    await w.done.wait()
                else:
                    await self._send_error(writer, "REPLACED")
                return
            if eof.done():
                return   # peer hung up (or spoke out of turn)
            await _send(writer, {"status": "TIMEOUT"})
        finally:
            if self._rooms.get(room) is w:
                del self._rooms[room]
            if eof is not None and not eof.done():
                await _cancel(eof)

    # ---- second arrival: pair and pipe
    async def _pair(self, room: str, w: _Waiter, reader, writer, peer):
        self._rooms.pop(room, None)
        w.paired.set_result("paired")
        self._active += 1
        try:
            try:
                await asyncio.wait_for(w.ready.wait(), 5.0)
            except asyncio.TimeoutError:
                await self._send_error(writer, "PEER_GONE")
                return
            await self._run_session(room, w, reader, writer, peer)
        finally:
            self._active -= 1
            w.done.set()

    async def _run_session(self, room, w: _Waiter, reader, writer, peer):
        # PAIRED goes to both sides before any byte is forwarded, so no protocol byte can overtake it.
        await _send(w.writer, {"status": "PAIRED", "self_addr": list(w.addr[:2]) if w.addr else None})
        await _send(writer, {"status": "PAIRED", "self_addr": list(peer[:2]) if peer else None})
        logger.info("room %s… paired", room[:6])
        state = _Session()
        t1 = asyncio.ensure_future(self._pump(w.reader, writer, state, "up"))
        t2 = asyncio.ensure_future(self._pump(reader, w.writer, state, "down"))
        wd = asyncio.ensure_future(self._watchdog(state))
        try:
            await asyncio.wait({t1, t2, wd}, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for t in (t1, t2, wd):
                t.cancel()
            await asyncio.gather(t1, t2, wd, return_exceptions=True)
            await _close(w.writer)
            logger.info("room %s… closed (up=%d B, down=%d B)", room[:6], state.total["up"], state.total["down"])

    async def _pump(self, src: asyncio.StreamReader, dst: asyncio.StreamWriter, state: _Session, direction: str):
        """Bounded read -> write -> drain loop: a slow receiver backpressures the sender via TCP."""
        while True:
            data = await src.read(COPY_BUF)
            if not data:
                return
            state.touch()
            state.total[direction] += len(data)
            if state.total[direction] > self.max_session_bytes:
                raise _CapExceeded(direction)
            dst.write(data)
            await dst.drain()
            state.touch()

    async def _watchdog(self, state: _Session):
        """Idle means NO traffic in either direction (a one-way bulk transfer is not idle)."""
        step = max(0.05, min(5.0, self.idle_timeout / 4))
        while True:
            await asyncio.sleep(step)
            if time.monotonic() - state.last > self.idle_timeout:
                return


async def _cancel(task: asyncio.Future | None):
    if task is None:
        return
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)


def _cert_fingerprint(cert_path: str) -> str:
    with open(cert_path, "r", encoding="ascii", errors="ignore") as cert_file:
        pem = cert_file.read()
    m = re.search(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", pem, re.DOTALL)
    if not m:
        raise ValueError(f"No certificate found in {cert_path}")
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(m.group(0))).hexdigest()


async def start_relay(
    # Remote peers need reachability; room checks and optional token auth run in RelayServer.
    host: str = "0.0.0.0",  # nosec B104
    port: int = DEFAULT_RELAY_PORT,
    cert: str | None = None,
    key: str | None = None,
    server: RelayServer | None = None,
) -> tuple[asyncio.AbstractServer, RelayServer]:
    """Start a relay (TLS if cert+key are given, plain TCP otherwise). Returns (asyncio server, state)."""
    srv = server or RelayServer()
    ctx = None
    if cert or key:
        if not (cert and key):
            raise ValueError("TLS needs both --cert and --key.")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
    aio = await asyncio.start_server(
        srv.handle, host, port, ssl=ctx, ssl_handshake_timeout=10.0 if ctx else None
    )
    return aio, srv


# --------------------------------------------------------------------------- client connector

async def _dial_relay(cfg: RelayConfig, timeout: float):
    ctx = None
    if cfg.tls:
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if cfg.fingerprint:   # pinned: trust exactly this certificate, no CA / hostname check
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                cfg.host,
                cfg.port,
                ssl=ctx,
                server_hostname=cfg.host if ctx else None,
                ssl_handshake_timeout=timeout if ctx else None,
            ),
            timeout + 1.0,
        )
    except ssl.SSLCertVerificationError as exc:
        raise RelayPinError(
            f"Relay TLS certificate verification failed ({exc.verify_message}). "
            "For a self-signed relay pass --relay-fingerprint <sha256>."
        ) from exc
    if cfg.tls and cfg.fingerprint:
        sslobj = writer.get_extra_info("ssl_object")
        der = sslobj.getpeercert(binary_form=True) if sslobj else None
        if not der or not hmac.compare_digest(hashlib.sha256(der).hexdigest(), cfg.fingerprint):
            await _close(writer)
            raise RelayPinError("Relay certificate fingerprint does not match --relay-fingerprint.")
    _set_keepalive(writer)
    return reader, writer


async def open_relay_stream(
    cfg: RelayConfig,
    room: str,
    role: str,
    pair_timeout: float | None = None,
    connect_timeout: float = 15.0,
):
    """
    Register `room` as "listen" (receiver) or "dial" (sender) and wait for PAIRED.
    Returns (reader, writer, paired_msg); reader/writer carry the raw Protocol v2 stream afterwards.
    pair_timeout=None waits until the relay's own pre-pairing timeout (raises RelayTimeout).
    """
    if role not in ("listen", "dial") or not ROOM_RE.fullmatch(room):
        raise ValueError("Invalid relay role or room id.")
    reader, writer = await _dial_relay(cfg, connect_timeout)
    try:
        hello = await _read_frame(reader, connect_timeout)
        if hello.get("v") != RELAY_PROTO:
            raise RelayError("Unsupported relay protocol version.")
        mac = ""
        if hello.get("auth"):
            if not cfg.token:
                raise RelayAuthError("Relay requires an access token (--relay-token / P2P_RELAY_TOKEN).")
            mac = _mac(cfg.token, str(hello.get("nonce", "")), role, room)
        await _send(writer, {"v": RELAY_PROTO, "op": role, "room": room, "mac": mac}, connect_timeout)
        while True:
            msg = await _read_frame(reader, pair_timeout)
            status = msg.get("status")
            if status == "PAIRED":
                return reader, writer, msg
            if status == "WAITING":
                continue
            if status == "TIMEOUT":
                raise RelayTimeout("No peer joined the relay room in time.")
            if status == "ERROR":
                reason = str(msg.get("reason", "unknown"))
                if reason == "AUTH":
                    raise RelayAuthError("Relay rejected the access token.")
                raise RelayError(f"Relay refused the connection: {reason}")
            raise RelayError(f"Unexpected relay status: {status!r}")
    except BaseException:
        await _close(writer)
        raise


async def serve_via_relay(cfg: RelayConfig, room: str, handler, stop: asyncio.Event, log=print):
    """
    Receiver side: dial out, wait for a sender, hand the raw stream to `handler(reader, writer)`
    (handle_receiver_session), then register again until `stop` is set. Retries transient failures.
    """
    backoff = 1.0
    while not stop.is_set():
        connect = asyncio.ensure_future(open_relay_stream(cfg, room, "listen", pair_timeout=None))
        stopper = asyncio.ensure_future(stop.wait())
        try:
            await asyncio.wait({connect, stopper}, return_when=asyncio.FIRST_COMPLETED)
        except asyncio.CancelledError:
            await _cancel(connect)
            await _cancel(stopper)
            raise
        if not connect.done():
            await _cancel(connect)
            await _cancel(stopper)
            return
        await _cancel(stopper)
        try:
            reader, writer, _ = connect.result()
        except RelayTimeout:
            backoff = 1.0
            continue
        except (RelayAuthError, RelayPinError):
            raise
        except (OSError, RelayError, asyncio.IncompleteReadError, asyncio.TimeoutError, ValueError) as exc:
            log(f"[Relay] Connection problem ({type(exc).__name__}: {exc}); retrying in {backoff:.0f}s...")
            try:
                await asyncio.wait_for(stop.wait(), backoff)
            except asyncio.TimeoutError:
                pass
            backoff = min(30.0, backoff * 2)
            continue
        backoff = 1.0
        try:
            await handler(reader, writer)
        finally:
            await _close(writer)


def is_retriable(exc: BaseException) -> bool:
    """Network-level failures are worth a reconnect + resume; auth/policy/user errors are not."""
    if isinstance(exc, (RelayAuthError, RelayPinError)):
        return False
    if isinstance(exc, RelayError):
        return True
    if isinstance(exc, (PermissionError, FileNotFoundError, IsADirectoryError, NotADirectoryError)):
        return False
    return isinstance(
        exc, (OSError, asyncio.IncompleteReadError, asyncio.TimeoutError, TimeoutError, EOFError)
    )


async def with_retries(op, retries: int = 0, log=print):
    """
    Run `await op()`; on a retriable network failure reconnect (op is called again) up to `retries`
    times. The receiver's bitfield makes each attempt resume instead of restarting.
    """
    attempt = 0
    while True:
        try:
            return await op()
        except Exception as exc:
            if attempt >= retries or not is_retriable(exc):
                raise
            attempt += 1
            delay = min(30.0, 2.0 ** attempt)
            log(f"[Retry] {type(exc).__name__}: {exc}; reconnecting ({attempt}/{retries}) in {delay:.0f}s...")
            await asyncio.sleep(delay)


async def send_via_relay(cfg: RelayConfig, room: str, send_fn, retries: int = 0,
                         pair_timeout: float = 360.0, log=print):
    """
    Sender side: dial the room and run `send_fn((reader, writer))` (send_file_session(stream=...)).
    On a dropped connection, reconnect through the same room up to `retries` times.
    """
    async def _once():
        reader, writer, _ = await open_relay_stream(cfg, room, "dial", pair_timeout=pair_timeout)
        return await send_fn((reader, writer))

    return await with_retries(_once, retries, log)


# --------------------------------------------------------------------------- server CLI

def add_server_arguments(p: argparse.ArgumentParser):
    # The relay CLI defaults to remote reachability; RelayServer validates rooms and optional tokens.
    p.add_argument("--listen", default="0.0.0.0", help="Bind address (default: all IPv4 interfaces).")  # nosec B104
    p.add_argument("--port", type=int, default=DEFAULT_RELAY_PORT)
    p.add_argument("--cert", help="TLS certificate (PEM). Omit together with --key and use --no-tls for plain TCP.")
    p.add_argument("--key", help="TLS private key (PEM).")
    p.add_argument("--no-tls", action="store_true", help="Plain TCP (testing, or behind a TLS-terminating proxy).")
    p.add_argument("--token", help="Access token clients must prove (prefer P2P_RELAY_TOKEN).")
    p.add_argument("--max-rooms", type=int, default=DEFAULT_MAX_ROOMS)
    p.add_argument("--max-conns-per-ip", type=int, default=DEFAULT_MAX_CONNS_PER_IP)
    p.add_argument("--pre-pair-timeout", type=float, default=PRE_PAIR_TIMEOUT)
    p.add_argument("--idle-timeout", type=float, default=IDLE_TIMEOUT)
    p.add_argument("--max-session-gib", type=float, default=DEFAULT_MAX_SESSION_BYTES / 1024 ** 3,
                   help="Max bytes per direction per session, in GiB.")


async def run_server(args) -> None:
    token = args.token or os.environ.get("P2P_RELAY_TOKEN") or None
    if args.token:
        print("[Security Note] --token is visible in the process list; prefer P2P_RELAY_TOKEN.", file=sys.stderr)
    if args.no_tls and (args.cert or args.key):
        raise ValueError("--no-tls cannot be combined with --cert/--key.")
    if not args.no_tls and not (args.cert and args.key):
        raise ValueError("TLS is on by default: pass --cert and --key, or --no-tls for plain TCP.")
    srv = RelayServer(
        token=token,
        max_rooms=args.max_rooms,
        max_conns_per_ip=args.max_conns_per_ip,
        pre_pair_timeout=args.pre_pair_timeout,
        idle_timeout=args.idle_timeout,
        max_session_bytes=int(args.max_session_gib * 1024 ** 3),
    )
    aio, _ = await start_relay(args.listen, args.port, None if args.no_tls else args.cert,
                               None if args.no_tls else args.key, server=srv)
    print(f"[Relay] Listening on {args.listen}:{args.port}  TLS={'off' if args.no_tls else 'on'}  "
          f"token={'required' if token else 'none'}")
    if not args.no_tls:
        fp = _cert_fingerprint(args.cert)
        print(f"[Relay] Certificate SHA-256 (use with --relay-fingerprint): {fp}")
    else:
        print("[Relay] WARNING: plain TCP. Room ids are visible to on-path observers; payload stays end-to-end encrypted.")
    async with aio:
        await aio.serve_forever()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="relay", description="P2P Zero-Trust LAN blind relay (Step 5B).")
    add_server_arguments(parser)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    try:
        asyncio.run(run_server(args))
    except KeyboardInterrupt:
        pass
    except ValueError as exc:
        print(f"[Relay] {exc}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()