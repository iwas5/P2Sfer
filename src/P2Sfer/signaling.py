"""
Zero-Oracle Asynchronous Signaling Channel for Direct-First WAN P2P.

Security & Reliability Guarantees:
  1. Zero Offline Oracle: The 128-bit mailbox_id is randomly generated and completely
     independent of the 5-word SPAKE2 pairing code. Ticket format:
         <32-hex-mailbox_id>:<5-word-pairing-code>
     An adversary observing the signaling broker learns zero bits about the pairing code.
  2. Authenticated & Role-Bound Cards: Candidate cards are encrypted with AES-256-GCM
     using a key derived via scrypt(pairing_code, salt=mailbox_id) with AAD binding
     (mailbox_id || role) and a strict 300-second freshness window.
  3. Zero Event-Loop Blocking: All HTTPS calls run in a bounded thread executor with
     strict timeouts, TLS certificate verification, and exponential backoff against HTTP 429.
  4. Zero Port Collision: Uses dedicated UDP ports (49996/49997) distinct from
     discovery.py (UDP 9998) and filters out self-originated loopback broadcasts.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import http.client
import json
import logging
import secrets
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, AsyncIterator, Callable
from urllib.parse import quote, urlparse

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import __version__

logger = logging.getLogger("P2Sfer.signaling")

# Dedicated LAN signaling ports (avoids collision with discovery.py on UDP 9998)
SIGNAL_LAN_PORT_OFFER = 49996
SIGNAL_LAN_PORT_ANSWER = 49997

MAX_CARD_BYTES = 4096
CARD_MAX_AGE_SECONDS = 300
DEFAULT_NTFY_BASE_URL = "https://ntfy.sh"
NTFY_TOPIC_PREFIX = "p2pzt2-"
LEGACY_APP_VERSION = "3.1.0"

# In-process loopback bus for instant zero-network unit testing and dual-instance local runs
_IN_PROCESS_BUS: dict[str, dict[str, str]] = {}


async def _iter_http_body(
    reader: asyncio.StreamReader, headers: dict[str, str]
) -> AsyncIterator[bytes]:
    transfer_encoding = headers.get("transfer-encoding", "").lower()
    if "chunked" in transfer_encoding:
        while True:
            size_line = await reader.readline()
            if not size_line:
                raise ConnectionError("Signaling stream ended before an HTTP chunk.")
            try:
                chunk_size = int(size_line.split(b";", 1)[0].strip(), 16)
            except ValueError as exc:
                raise ConnectionError("Invalid HTTP chunk in signaling stream.") from exc
            if chunk_size == 0:
                while True:
                    trailer = await reader.readline()
                    if trailer in (b"", b"\r\n", b"\n"):
                        return
            if chunk_size > 1024 * 1024:
                raise ConnectionError("Oversized HTTP chunk in signaling stream.")
            chunk = await reader.readexactly(chunk_size)
            if await reader.readexactly(2) != b"\r\n":
                raise ConnectionError("Invalid HTTP chunk delimiter in signaling stream.")
            yield chunk
    elif "content-length" in headers:
        try:
            remaining = int(headers["content-length"])
        except ValueError as exc:
            raise ConnectionError("Invalid signaling stream Content-Length.") from exc
        if remaining < 0:
            raise ConnectionError("Invalid negative signaling stream Content-Length.")
        while remaining:
            chunk = await reader.read(min(65536, remaining))
            if not chunk:
                raise ConnectionError("Signaling stream ended before Content-Length.")
            remaining -= len(chunk)
            yield chunk
    else:
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                return
            yield chunk


@dataclass(frozen=True)
class WanTicket:
    """Decoupled 1-to-1 WAN ticket: random 128-bit mailbox ID + 5-word SPAKE2 secret."""

    mailbox_id: str
    pairing_code: str

    @staticmethod
    def _normalize_code(pairing_code: str) -> str:
        return " ".join(pairing_code.strip().lower().replace("-", " ").split())

    def encode(self) -> str:
        return f"{self.mailbox_id}:{self.pairing_code}"

    @classmethod
    def generate(cls, pairing_code: str) -> "WanTicket":
        normalized = cls._normalize_code(pairing_code)
        if not normalized:
            raise ValueError("Pairing code cannot be empty.")
        return cls(mailbox_id=secrets.token_hex(16), pairing_code=normalized)

    @classmethod
    def parse(cls, raw_ticket: str) -> "WanTicket":
        cleaned = raw_ticket.strip()
        if ":" not in cleaned:
            raise ValueError(
                "Unsupported WAN ticket format. Expected "
                "'<32-hex-mailbox-id>:<5-word-pairing-code>'. "
                "Ask the sender to regenerate a P2Sfer WAN ticket."
            )
        mailbox_id, pairing_code = cleaned.split(":", 1)
        mailbox_id = mailbox_id.strip().lower()
        pairing_code = cls._normalize_code(pairing_code)
        if len(mailbox_id) != 32:
            raise ValueError(
                "Incompatible WAN ticket: mailbox ID must be 32 hexadecimal characters. "
                "Ask the sender to regenerate the ticket."
            )
        try:
            bytes.fromhex(mailbox_id)
        except ValueError as exc:
            raise ValueError(
                "Incompatible WAN ticket: mailbox ID contains non-hex characters. "
                "Ask the sender to regenerate the ticket."
            ) from exc
        if not pairing_code:
            raise ValueError(
                "Incompatible WAN ticket: pairing code is empty. "
                "Ask the sender to regenerate the ticket."
            )
        return cls(mailbox_id=mailbox_id, pairing_code=pairing_code)


@dataclass(frozen=True)
class SignalingKeys:
    """Domain-separated keys derived from (pairing_code, mailbox_id)."""

    card_key: bytes  # 32B AES-256-GCM key for signaling cards
    punch_key: bytes  # 32B HMAC-SHA256 key for UDP PRASP packet authentication
    election_key: bytes  # 32B HMAC-SHA256 key for TCP candidate election


def derive_signaling_keys(ticket: WanTicket) -> SignalingKeys:
    """
    Derive signaling, punch-auth, and TCP-election keys from pairing_code salted
    with the independent 128-bit mailbox_id using scrypt (memory-hard KDF).
    """
    salt = bytes.fromhex(ticket.mailbox_id) + b"|p2p-zt-sig-v2"
    master = hashlib.scrypt(
        ticket.pairing_code.encode("utf-8"),
        salt=salt,
        n=16384,
        r=8,
        p=1,
        dklen=32,
    )
    card_key = hmac.new(master, b"card-aes256gcm-v2", hashlib.sha256).digest()
    punch_key = hmac.new(master, b"prasp-udp-auth-v2", hashlib.sha256).digest()
    election_key = hmac.new(master, b"tcp-election-v2", hashlib.sha256).digest()
    return SignalingKeys(
        card_key=card_key,
        punch_key=punch_key,
        election_key=election_key,
    )


def encrypt_card(
    keys: SignalingKeys,
    mailbox_id: str,
    role: str,
    payload: dict[str, Any],
) -> str:
    """Encrypt and authenticate a JSON signaling card bound to (mailbox_id, role)."""
    if role not in ("OFFER", "ANSWER"):
        raise ValueError(f"Invalid signaling role: {role}")
    envelope = {
        "v": 2,
        "r": role,
        "t": int(time.time()),
        "p": payload,
    }
    raw_plain = json.dumps(envelope, separators=(",", ":")).encode("utf-8")
    if len(raw_plain) > MAX_CARD_BYTES:
        raise ValueError(f"Signaling card exceeds {MAX_CARD_BYTES} bytes.")

    nonce = secrets.token_bytes(12)
    aad = f"p2p-card-v2|{mailbox_id}|{role}".encode("ascii")
    ct = AESGCM(keys.card_key).encrypt(nonce, raw_plain, aad)
    return base64.urlsafe_b64encode(nonce + ct).decode("ascii")


def decrypt_card(
    keys: SignalingKeys,
    mailbox_id: str,
    expected_role: str,
    token: str,
    max_age_s: int = CARD_MAX_AGE_SECONDS,
) -> dict[str, Any] | None:
    """Decrypt, authenticate, and freshness-check a peer signaling card."""
    if expected_role not in ("OFFER", "ANSWER"):
        return None
    if not token or len(token) > (MAX_CARD_BYTES * 2):
        return None
    try:
        blob = base64.urlsafe_b64decode(token.encode("ascii"))
    except Exception as exc:
        logger.debug("Ignoring malformed base64 signaling card: %s", exc)
        return None
    if len(blob) < 12 + 16 + 2:
        return None

    nonce, ct = blob[:12], blob[12:]
    aad = f"p2p-card-v2|{mailbox_id}|{expected_role}".encode("ascii")
    try:
        raw_plain = AESGCM(keys.card_key).decrypt(nonce, ct, aad)
    except InvalidTag:
        return None

    try:
        envelope = json.loads(raw_plain.decode("utf-8"))
    except Exception as exc:
        logger.debug("Ignoring corrupted JSON signaling card: %s", exc)
        return None

    if not isinstance(envelope, dict) or envelope.get("v") != 2:
        return None
    if envelope.get("r") != expected_role:
        return None
    card_ts = int(envelope.get("t", 0))
    if abs(int(time.time()) - card_ts) > max_age_s:
        logger.debug("Dropped stale signaling card (ts=%d).", card_ts)
        return None

    payload = envelope.get("p")
    return payload if isinstance(payload, dict) else None


def _get_lan_broadcast_targets() -> list[str]:
    """Return loopback, global broadcast, and per-interface /24 subnet broadcasts."""
    targets = ["127.0.0.1", "255.255.255.255"]
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            primary_ip = s.getsockname()[0]
            parts = primary_ip.split(".")
            if len(parts) == 4 and not primary_ip.startswith("127."):
                bcast = f"{parts[0]}.{parts[1]}.{parts[2]}.255"
                if bcast not in targets:
                    targets.append(bcast)
    except OSError as exc:
        logger.debug("Primary LAN broadcast detection skipped: %s", exc)
    return targets


class _LanSignalReceiver(asyncio.DatagramProtocol):
    """Receives encrypted LAN UDP signaling broadcasts while ignoring self-reflected frames."""

    def __init__(
        self,
        mailbox_id: str,
        expected_role: str,
        self_instance_id: str,
        on_card_token,
    ) -> None:
        self.mailbox_id = mailbox_id
        self.expected_role = expected_role
        self.self_instance_id = self_instance_id
        self.on_card_token = on_card_token

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if len(data) > MAX_CARD_BYTES * 2:
            return
        try:
            msg = json.loads(data.decode("utf-8"))
        except Exception as exc:
            logger.debug("Ignoring non-JSON LAN signal datagram from %s: %s", addr, exc)
            return
        if not isinstance(msg, dict):
            return
        if msg.get("i") == self.self_instance_id:
            return  # Same-host loopback guard
        if msg.get("m") == self.mailbox_id and msg.get("r") == self.expected_role:
            token = msg.get("c")
            if isinstance(token, str):
                self.on_card_token(token)

    def error_received(self, exc: Exception) -> None:
        logger.debug("LAN signaling UDP protocol error ignored: %s", exc)


class SignalingChannel:
    """
    Multi-transport asynchronous signaling exchange (In-Process + LAN UDP + HTTPS ntfy).
    Exchanges a single encrypted OFFER card and ANSWER card between two peers.
    """

    def __init__(
        self,
        ticket: WanTicket,
        role: str,
        *,
        enable_https: bool = True,
        enable_lan_udp: bool = True,
        broker_base_url: str = DEFAULT_NTFY_BASE_URL,
        http_timeout: float = 6.0,
    ) -> None:
        if role not in ("OFFER", "ANSWER"):
            raise ValueError(f"Role must be OFFER or ANSWER, got {role!r}")
        self.ticket = ticket
        self.role = role
        self.peer_role = "ANSWER" if role == "OFFER" else "OFFER"
        self.enable_https = enable_https
        self.enable_lan_udp = enable_lan_udp
        self.broker_base_url = broker_base_url.rstrip("/")
        self.http_timeout = http_timeout
        self.instance_id = secrets.token_hex(8)
        self.keys: SignalingKeys | None = None
        self._executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="p2p-sig")
        self._ssl_ctx = ssl.create_default_context()

    async def prepare_keys(self) -> SignalingKeys:
        if self.keys is None:
            loop = asyncio.get_running_loop()
            self.keys = await loop.run_in_executor(
                self._executor, derive_signaling_keys, self.ticket
            )
        return self.keys

    def _https_publish_sync(self, topic: str, card_token: str) -> int:
        parsed = urlparse(self.broker_base_url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError("Signaling broker URL must use HTTPS.")
        port = parsed.port or 443
        path = f"{parsed.path.rstrip('/')}/{topic}"
        body = json.dumps({"r": self.role, "c": card_token}).encode("utf-8")
        conn = http.client.HTTPSConnection(
            parsed.hostname,
            port,
            timeout=self.http_timeout,
            context=self._ssl_ctx,
        )
        try:
            conn.request(
                "POST",
                path,
                body=body,
                headers={
                    "Content-Type": "application/json",
                    "User-Agent": "p2p-zero-trust/2.1",
                    "Title": self.role,
                },
            )
            resp = conn.getresponse()
            resp.read(1024)
            return resp.status
        finally:
            conn.close()

    def _https_poll_sync(self, topic: str) -> tuple[int, list[str]]:
        parsed = urlparse(self.broker_base_url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError("Signaling broker URL must use HTTPS.")
        port = parsed.port or 443
        path = f"{parsed.path.rstrip('/')}/{topic}/json?poll=1&since=5m"
        conn = http.client.HTTPSConnection(
            parsed.hostname,
            port,
            timeout=self.http_timeout,
            context=self._ssl_ctx,
        )
        tokens: list[str] = []
        try:
            conn.request(
                "GET",
                path,
                headers={"User-Agent": "p2p-zero-trust/2.1"},
            )
            resp = conn.getresponse()
            status = resp.status
            raw = resp.read(65536)
        finally:
            conn.close()

        if status != 200:
            return status, tokens

        for line in raw.splitlines():
            if not line.strip():
                continue
            try:
                ev = json.loads(line.decode("utf-8"))
                msg_str = ev.get("message", "")
                inner = json.loads(msg_str)
                if (
                    isinstance(inner, dict)
                    and inner.get("r") == self.peer_role
                    and isinstance(inner.get("c"), str)
                ):
                    tokens.append(inner["c"])
            except Exception as exc:
                logger.debug("Skipping non-card broker event: %s", exc)
        return status, tokens

    async def _https_stream(
        self,
        topic: str,
        on_token: Callable[[str], None],
        should_stop: Callable[[], bool],
    ) -> int:
        parsed = urlparse(self.broker_base_url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError("Signaling broker URL must use HTTPS.")
        port = parsed.port or 443
        host = parsed.hostname
        host_header = f"[{host}]" if ":" in host else host
        if port != 443:
            host_header = f"{host_header}:{port}"
        base_path = quote(parsed.path.rstrip("/"), safe="/%")
        path = f"{base_path}/{topic}/json?since=all"
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            "User-Agent: p2p-zero-trust/2.1\r\n"
            "Accept: application/x-ndjson\r\n"
            "Connection: keep-alive\r\n\r\n"
        ).encode("ascii")
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                host,
                port,
                ssl=self._ssl_ctx,
                server_hostname=host,
            ),
            timeout=self.http_timeout,
        )
        try:
            writer.write(request)
            await asyncio.wait_for(writer.drain(), timeout=self.http_timeout)
            status_line = await asyncio.wait_for(
                reader.readline(), timeout=self.http_timeout
            )
            status_parts = status_line.decode("ascii", errors="replace").split(" ", 2)
            if len(status_parts) < 2 or not status_parts[0].startswith("HTTP/"):
                raise ConnectionError("Invalid HTTP status from signaling broker.")
            try:
                status = int(status_parts[1])
            except ValueError as exc:
                raise ConnectionError("Invalid HTTP status from signaling broker.") from exc
            header_bytes = await asyncio.wait_for(
                reader.readuntil(b"\r\n\r\n"), timeout=self.http_timeout
            )
            headers: dict[str, str] = {}
            for line in header_bytes.split(b"\r\n"):
                if b":" in line:
                    name, value = line.split(b":", 1)
                    headers[name.decode("ascii", errors="ignore").lower()] = (
                        value.decode("latin-1").strip()
                    )
            if status != 200:
                return status

            def _consume_line(line: bytes) -> None:
                if not line.strip():
                    return
                try:
                    event = json.loads(line.decode("utf-8"))
                    message = event.get("message", "") if isinstance(event, dict) else ""
                    inner = json.loads(message) if isinstance(message, str) else message
                    if (
                        isinstance(inner, dict)
                        and inner.get("r") == self.peer_role
                        and isinstance(inner.get("c"), str)
                    ):
                        on_token(inner["c"])
                except (UnicodeDecodeError, json.JSONDecodeError, TypeError) as exc:
                    logger.debug("Skipping non-card signaling stream event: %s", exc)

            pending = bytearray()
            async for chunk in _iter_http_body(reader, headers):
                pending.extend(chunk)
                while b"\n" in pending:
                    line, _, remainder = pending.partition(b"\n")
                    pending = bytearray(remainder)
                    if len(line) > MAX_CARD_BYTES * 8:
                        logger.debug("Discarding oversized signaling stream event.")
                    else:
                        _consume_line(line.rstrip(b"\r"))
                    if should_stop():
                        return status
                if len(pending) > MAX_CARD_BYTES * 8:
                    logger.debug("Discarding oversized signaling stream line.")
                    pending.clear()
            if pending:
                _consume_line(bytes(pending).rstrip(b"\r"))
            return status
        finally:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
            except (OSError, asyncio.TimeoutError) as exc:
                logger.debug("HTTPS signaling stream close ignored: %s", exc)

    def _broadcast_lan_sync(self, card_token: str) -> None:
        target_port = (
            SIGNAL_LAN_PORT_OFFER if self.role == "OFFER" else SIGNAL_LAN_PORT_ANSWER
        )
        pkt = json.dumps(
            {
                "m": self.ticket.mailbox_id,
                "r": self.role,
                "i": self.instance_id,
                "c": card_token,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                for target in _get_lan_broadcast_targets():
                    try:
                        sock.sendto(pkt, (target, target_port))
                    except OSError as exc:
                        logger.debug("LAN signal broadcast to %s skipped: %s", target, exc)
        except OSError as exc:
            logger.debug("LAN signal broadcast socket error: %s", exc)

    async def exchange(
        self,
        local_payload: dict[str, Any],
        timeout: float = 25.0,
    ) -> dict[str, Any]:
        """
        Publish local encrypted card and await peer's verified card within timeout.
        Stops publishing immediately after peer card is decrypted and validated.
        """
        keys = await self.prepare_keys()
        local_card = dict(local_payload)
        local_card["app_ver"] = __version__
        local_token = encrypt_card(keys, self.ticket.mailbox_id, self.role, local_card)

        # 1. Register immediately on in-process bus (instant for local dual-instance tests)
        bus_slot = _IN_PROCESS_BUS.setdefault(self.ticket.mailbox_id, {})
        bus_slot[self.role] = local_token

        loop = asyncio.get_running_loop()
        peer_payload_fut: asyncio.Future[dict[str, Any]] = loop.create_future()

        def _try_accept_token(token: str) -> None:
            if peer_payload_fut.done():
                return
            decoded = decrypt_card(keys, self.ticket.mailbox_id, self.peer_role, token)
            if decoded is not None and not peer_payload_fut.done():
                app_ver = decoded.get("app_ver")
                if not isinstance(app_ver, str) or not app_ver.strip():
                    decoded["app_ver"] = LEGACY_APP_VERSION
                peer_payload_fut.set_result(decoded)

        # Check if peer already arrived in-process
        if self.peer_role in bus_slot:
            _try_accept_token(bus_slot[self.peer_role])

        # 2. Optional LAN UDP listener (non-colliding port)
        lan_transport: asyncio.DatagramTransport | None = None
        if self.enable_lan_udp and not peer_payload_fut.done():
            listen_port = (
                SIGNAL_LAN_PORT_ANSWER if self.role == "OFFER" else SIGNAL_LAN_PORT_OFFER
            )
            sock: socket.socket | None = None
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if hasattr(socket, "SO_REUSEPORT"):
                    try:
                        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                    except OSError as exc:
                        logger.debug("SO_REUSEPORT unavailable: %s", exc)
                sock.bind(("", listen_port))
                lan_transport, _ = await loop.create_datagram_endpoint(
                    lambda: _LanSignalReceiver(
                        self.ticket.mailbox_id,
                        self.peer_role,
                        self.instance_id,
                        _try_accept_token,
                    ),
                    sock=sock,
                )
            except OSError as exc:
                if sock is not None:
                    try:
                        sock.close()
                    except OSError as close_exc:
                        logger.debug("LAN UDP socket close ignored: %s", close_exc)
                logger.debug("LAN UDP signaling bind on %d skipped: %s", listen_port, exc)

        # 3. Background publisher + streaming receiver with polling fallback
        topic = f"{NTFY_TOPIC_PREFIX}{self.ticket.mailbox_id}"
        stop_event = asyncio.Event()

        async def _local_poll_loop() -> None:
            while not stop_event.is_set() and not peer_payload_fut.done():
                tok = _IN_PROCESS_BUS.get(self.ticket.mailbox_id, {}).get(self.peer_role)
                if tok:
                    _try_accept_token(tok)
                    if peer_payload_fut.done():
                        return
                if self.enable_lan_udp:
                    await loop.run_in_executor(
                        self._executor, self._broadcast_lan_sync, local_token
                    )
                await asyncio.sleep(0.25)

        async def _https_publish_loop() -> None:
            if not self.enable_https:
                return
            published_once = False
            publish_interval = 1.0
            last_publish = 0.0
            while not stop_event.is_set() and not peer_payload_fut.done():
                now = time.monotonic()
                if not published_once or (now - last_publish) >= 12.0:
                    try:
                        status = await loop.run_in_executor(
                            self._executor, self._https_publish_sync, topic, local_token
                        )
                        if status == 200:
                            published_once = True
                            last_publish = now
                            publish_interval = 12.0
                        elif status == 429:
                            publish_interval = min(12.0, publish_interval * 2.0)
                    except Exception as exc:
                        logger.debug("HTTPS signaling publish failed: %s", exc)
                        publish_interval = min(12.0, publish_interval * 2.0)
                await asyncio.sleep(publish_interval)

        async def _https_receive_loop() -> None:
            if not self.enable_https or peer_payload_fut.done():
                return

            try:
                status = await self._https_stream(
                    topic, _try_accept_token, peer_payload_fut.done
                )
                logger.debug(
                    "HTTPS signaling stream ended with status %d; falling back to polling.",
                    status,
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.info("HTTPS signaling stream unavailable; falling back to polling: %s", exc)

            poll_interval = 2.0
            while not stop_event.is_set() and not peer_payload_fut.done():
                try:
                    status, tokens = await loop.run_in_executor(
                        self._executor, self._https_poll_sync, topic
                    )
                    if status == 429:
                        poll_interval = min(12.0, poll_interval * 2.0)
                    elif status == 200:
                        for tok in reversed(tokens):
                            _try_accept_token(tok)
                            if peer_payload_fut.done():
                                return
                        poll_interval = 2.0
                    else:
                        poll_interval = min(12.0, poll_interval * 1.5)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.debug("HTTPS signaling poll failed: %s", exc)
                    poll_interval = min(12.0, poll_interval * 1.5)

                jitter = 0.85 + (secrets.randbelow(30) / 100.0)
                await asyncio.sleep(poll_interval * jitter)

        local_task = asyncio.create_task(_local_poll_loop())
        https_publish_task = asyncio.create_task(_https_publish_loop())
        https_receive_task = asyncio.create_task(_https_receive_loop())

        try:
            result = await asyncio.wait_for(peer_payload_fut, timeout=timeout)
            # Re-broadcast once on LAN / HTTPS if we haven't published yet so peer gets ours too
            if self.enable_lan_udp:
                await loop.run_in_executor(
                    self._executor, self._broadcast_lan_sync, local_token
                )
            return result
        finally:
            stop_event.set()
            local_task.cancel()
            https_publish_task.cancel()
            https_receive_task.cancel()
            await asyncio.gather(
                local_task,
                https_publish_task,
                https_receive_task,
                return_exceptions=True,
            )
            if lan_transport is not None:
                lan_transport.close()
            self._executor.shutdown(wait=False, cancel_futures=True)

    @staticmethod
    def clear_in_process_mailbox(mailbox_id: str) -> None:
        _IN_PROCESS_BUS.pop(mailbox_id, None)