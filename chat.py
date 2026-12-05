"""Step 2: Encrypted Chat & Live RTT Ping/Pong over AES-256-GCM with replay protection."""

from __future__ import annotations

import asyncio
import logging
import struct
import time
from typing import Awaitable, Callable

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import (
    CHAT_SEQ_OFFSET,
    FRAME_HEADER_FORMAT,
    MAX_CHAT,
    MSG_CHAT,
    MSG_PING,
    MSG_PONG,
    PING_INTERVAL_SECONDS,
    PING_SEQ_OFFSET,
)
from .security import build_aad, build_deterministic_nonce

logger = logging.getLogger("p2p_lan.chat")

CHAT_PACKET_TYPES = (MSG_CHAT, MSG_PING, MSG_PONG)


class ChatSession:
    """
    Manages encrypted chat messages (MSG_CHAT) and live RTT probes (MSG_PING / MSG_PONG)
    over an established session's directional AES-256-GCM keys.
    - Uses dedicated disjoint sequence ranges (CHAT_SEQ_OFFSET / PING_SEQ_OFFSET) so nonces
      never collide with control, manifest, delta, chunk, or EOF frames.
    - Enforces strict monotonic sequence counters on receive for replay protection.
    """

    def __init__(
        self,
        send_frame: Callable[[int, bytes], Awaitable[None]],
        path_label: str = "LAN",
        on_message: Callable[[str], None] | None = None,
        on_status: Callable[[str], None] | None = None,
    ):
        self.send_frame = send_frame
        self.path = path_label
        self.rtt_ms: float | None = None
        self._ping_sent: dict[int, float] = {}
        self.on_message: Callable[[str], None] = on_message or (lambda text: None)
        self.on_status: Callable[[str], None] = on_status or (lambda status: None)

        # Monotonic counters for outbound frames and inbound replay protection
        self._tx_chat_counter: int = 0
        self._tx_ping_counter: int = 0
        self._rx_last_chat_seq: int = CHAT_SEQ_OFFSET
        self._rx_last_ping_seq: int = PING_SEQ_OFFSET

    def next_tx_seq(self, msg_type: int) -> int:
        """Return a strictly increasing sequence number in the disjoint chat/ping nonce space."""
        if msg_type == MSG_CHAT:
            self._tx_chat_counter += 1
            return CHAT_SEQ_OFFSET + self._tx_chat_counter
        self._tx_ping_counter += 1
        return PING_SEQ_OFFSET + self._tx_ping_counter

    def validate_rx_seq(self, msg_type: int, seq_id: int) -> bool:
        """Replay protection: reject any chat/ping/pong frame with seq_id <= last seen."""
        if msg_type == MSG_CHAT:
            if seq_id <= self._rx_last_chat_seq:
                return False
            self._rx_last_chat_seq = seq_id
            return True
        if msg_type in (MSG_PING, MSG_PONG):
            if seq_id <= self._rx_last_ping_seq:
                return False
            self._rx_last_ping_seq = seq_id
            return True
        return False

    async def send_chat(self, text: str) -> None:
        raw = text.encode("utf-8")
        if len(raw) > MAX_CHAT:
            raise ValueError(f"Chat message exceeds {MAX_CHAT} bytes limit.")
        if not raw:
            return
        await self.send_frame(MSG_CHAT, raw)

    async def ping_loop(self, every: float = PING_INTERVAL_SECONDS) -> None:
        n = 0
        while True:
            n += 1
            self._ping_sent[n] = time.perf_counter()
            if len(self._ping_sent) > 64:
                oldest = next(iter(self._ping_sent))
                self._ping_sent.pop(oldest, None)
            await self.send_frame(MSG_PING, n.to_bytes(4, "big"))
            await asyncio.sleep(every)

    async def handle(self, msg_type: int, payload: bytes, seq_id: int | None = None) -> None:
        if seq_id is not None and not self.validate_rx_seq(msg_type, seq_id):
            logger.warning("Dropped replayed/out-of-order chat/ping frame (seq=%d)", seq_id)
            return

        if msg_type == MSG_CHAT:
            if len(payload) > MAX_CHAT:
                raise ValueError(f"Security Alert: Incoming chat frame ({len(payload)} B) > MAX_CHAT.")
            self.on_message(payload.decode("utf-8", errors="replace"))
        elif msg_type == MSG_PING:
            if len(payload) != 4:
                raise ValueError("Invalid MSG_PING payload length.")
            await self.send_frame(MSG_PONG, payload)
        elif msg_type == MSG_PONG:
            if len(payload) != 4:
                raise ValueError("Invalid MSG_PONG payload length.")
            n = int.from_bytes(payload, "big")
            t0 = self._ping_sent.pop(n, None)
            if t0 is not None:
                self.rtt_ms = (time.perf_counter() - t0) * 1000.0
                self.on_status(f"Connected via {self.path} - {self.rtt_ms:.0f} ms")


def pack_encrypted_chat_frame(
    aesgcm: AESGCM,
    salt_4b: bytes,
    session_id: bytes,
    msg_type: int,
    seq_num: int,
    payload: bytes,
) -> bytes:
    """Encrypt a chat/ping/pong frame using the session's directional AES-256-GCM key."""
    if msg_type == MSG_CHAT and len(payload) > MAX_CHAT:
        raise ValueError(f"Chat frame exceeds {MAX_CHAT} B limit.")
    nonce = build_deterministic_nonce(salt_4b, seq_num)
    aad = build_aad(session_id, msg_type, seq_num, False)
    ciphertext = aesgcm.encrypt(nonce, payload, aad)
    header = struct.pack(FRAME_HEADER_FORMAT, msg_type, seq_num, False, len(ciphertext))
    return header + ciphertext


def unpack_encrypted_chat_frame(
    aesgcm: AESGCM,
    salt_4b: bytes,
    session_id: bytes,
    msg_type: int,
    seq_num: int,
    is_comp: bool,
    ciphertext: bytes,
) -> bytes:
    """Authenticate and decrypt an incoming chat/ping/pong frame."""
    if is_comp or len(ciphertext) > MAX_CHAT + 16 or len(ciphertext) < 16:
        raise ValueError("Security Alert: Malformed or oversized chat/ping frame.")
    nonce = build_deterministic_nonce(salt_4b, seq_num)
    aad = build_aad(session_id, msg_type, seq_num, False)
    return aesgcm.decrypt(nonce, ciphertext, aad)