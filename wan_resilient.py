# SPDX-License-Identifier: GPL-3.0-or-later
"""
Self-Healing Auto-Reconnect Layer for Direct-First WAN + PRASP UDP Transfers.

Handles real-world 4G/5G CGNAT drops, Wi-Fi handoffs, and NAT pinhole resets mid-transfer:
  - Deterministically rotates the 128-bit mailbox ID per retry attempt using ONLY
    the original random mailbox_id (NEVER the pairing code -> preserves Zero-Oracle).
  - Automatically re-runs the 5-Tier Direct-First Ladder (LAN -> IPv6 -> TCP -> PRASP UDP
    -> optional --relay) on each attempt.
  - Resumes immediately from Protocol v2's `.part` + `.part.meta` bitfield with zero
    re-transmitted completed chunks.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
from dataclasses import dataclass, field
from typing import Any, Callable

from .protocol import handle_receiver_session, send_file_session
from .signaling import DEFAULT_NTFY_BASE_URL, SignalingChannel, WanTicket
from .wan_direct import (
    RelayOptInConfig,
    WanConnection,
    establish_direct_wan_connection,
)

logger = logging.getLogger("p2p_lan.wan_resilient")

# Exceptions that indicate a transient network/NAT drop (safe to auto-reconnect)
RETRYABLE_ERRORS = (
    ConnectionError,
    TimeoutError,
    asyncio.TimeoutError,
    asyncio.IncompleteReadError,
    OSError,
)


@dataclass
class TransferAttemptRecord:
    attempt: int
    path_label: str
    transport_kind: str
    rtt_ms: float
    succeeded: bool
    error: str = ""


@dataclass
class ResilientTransferSummary:
    completed: bool
    attempts: list[TransferAttemptRecord] = field(default_factory=list)


def derive_attempt_ticket(base_ticket: WanTicket, attempt: int) -> WanTicket:
    """
    Derive a clean signaling mailbox for retry `attempt >= 1` strictly from the
    independent random `base_ticket.mailbox_id` (NEVER mixing in `pairing_code`).
    This prevents stale broker cards from colliding with retries while preserving
    strict Zero-Oracle security against offline dictionary attacks.
    """
    if attempt < 0:
        raise ValueError("Attempt number cannot be negative.")
    if attempt == 0:
        return base_ticket
    raw = bytes.fromhex(base_ticket.mailbox_id) + f"|p2p-retry-v2|{attempt}".encode("ascii")
    next_mailbox = hashlib.sha256(raw).hexdigest()[:32]
    return WanTicket(mailbox_id=next_mailbox, pairing_code=base_ticket.pairing_code)


async def _close_conn_quietly(conn: WanConnection | None) -> None:
    if conn is None:
        return
    try:
        conn.writer.close()
        await asyncio.wait_for(conn.writer.wait_closed(), timeout=1.5)
    except Exception as exc:
        logger.debug("Quiet connection close ignored: %s", exc)


async def direct_receive_file(
    ticket: WanTicket,
    save_dir: str,
    *,
    auto_confirm_sas: bool = False,
    sas_callback: Callable[..., Any] | None = None,
    progress_callback: Callable[..., Any] | None = None,
    on_chat_message: Callable[[str], None] | None = None,
    on_chat_status: Callable[[str], None] | None = None,
    on_chat_ready: Callable[..., None] | None = None,
    on_status: Callable[[str], None] | None = None,
    max_reconnects: int = 4,
    enable_https_signaling: bool = True,
    enable_lan_signaling: bool = True,
    enable_stun: bool = True,
    allow_tcp: bool = True,
    broker_base_url: str = DEFAULT_NTFY_BASE_URL,
    relay_opt_in: RelayOptInConfig | None = None,
    delta: bool = False,
    udp_idle_timeout: float = 18.0,
) -> ResilientTransferSummary:
    """
    Receive a file or folder over Direct-First WAN with automatic self-healing
    reconnect + Protocol v2 bitfield resume on mid-transfer network drops.
    """
    emit = on_status or (lambda msg: logger.info("%s", msg))
    summary = ResilientTransferSummary(completed=False)
    done_ev = asyncio.Event()

    for attempt in range(max_reconnects + 1):
        attempt_ticket = derive_attempt_ticket(ticket, attempt)
        if attempt > 0:
            backoff = min(6.0, 1.0 * attempt)
            emit(f"Connection interrupted — self-healing retry {attempt}/{max_reconnects} in {backoff:.0f}s...")
            await asyncio.sleep(backoff)

        conn: WanConnection | None = None
        try:
            conn = await establish_direct_wan_connection(
                ticket=attempt_ticket,
                is_sender=False,
                enable_https_signaling=enable_https_signaling,
                enable_lan_signaling=enable_lan_signaling,
                enable_stun=enable_stun,
                allow_tcp=allow_tcp,
                broker_base_url=broker_base_url,
                relay_opt_in=relay_opt_in,
                on_status=emit,
                udp_idle_timeout=udp_idle_timeout,
            )

            kwargs: dict[str, Any] = {
                "auto_confirm_sas": auto_confirm_sas,
                "done_event": done_ev,
                "path_label": conn.path_label,
            }
            if sas_callback is not None:
                kwargs["sas_callback"] = sas_callback
            if progress_callback is not None:
                kwargs["progress_callback"] = progress_callback
            if on_chat_message is not None:
                kwargs["on_chat_message"] = on_chat_message
            if on_chat_status is not None:
                kwargs["on_chat_status"] = on_chat_status
            if on_chat_ready is not None:
                kwargs["on_chat_ready"] = on_chat_ready
            if delta:
                kwargs["delta"] = True

            await handle_receiver_session(
                conn.reader,
                conn.writer,
                ticket.pairing_code,
                save_dir,
                **kwargs,
            )

            if done_ev.is_set():
                summary.completed = True
                summary.attempts.append(
                    TransferAttemptRecord(
                        attempt=attempt,
                        path_label=conn.path_label,
                        transport_kind=conn.transport_kind,
                        rtt_ms=conn.rtt_ms,
                        succeeded=True,
                    )
                )
                return summary

            # handle_receiver_session catches transport drops internally and returns without setting done_ev
            summary.attempts.append(
                TransferAttemptRecord(
                    attempt=attempt,
                    path_label=conn.path_label,
                    transport_kind=conn.transport_kind,
                    rtt_ms=conn.rtt_ms,
                    succeeded=False,
                    error="Session interrupted before completion",
                )
            )
            if attempt >= max_reconnects:
                raise ConnectionError(
                    f"Receiver did not complete transfer after {max_reconnects + 1} attempts."
                )

        except RETRYABLE_ERRORS as exc:
            summary.attempts.append(
                TransferAttemptRecord(
                    attempt=attempt,
                    path_label=conn.path_label if conn else "CONNECTING",
                    transport_kind=conn.transport_kind if conn else "none",
                    rtt_ms=conn.rtt_ms if conn else 0.0,
                    succeeded=False,
                    error=f"{type(exc).__name__}: {exc}",
                )
            )
            if attempt >= max_reconnects:
                raise
        finally:
            await _close_conn_quietly(conn)
            SignalingChannel.clear_in_process_mailbox(attempt_ticket.mailbox_id)

    return summary


async def direct_send_file(
    filepath: str,
    ticket: WanTicket,
    *,
    auto_confirm_sas: bool = False,
    sas_callback: Callable[..., Any] | None = None,
    progress_callback: Callable[..., Any] | None = None,
    on_chat_message: Callable[[str], None] | None = None,
    on_chat_status: Callable[[str], None] | None = None,
    on_chat_ready: Callable[..., None] | None = None,
    on_status: Callable[[str], None] | None = None,
    max_reconnects: int = 4,
    enable_https_signaling: bool = True,
    enable_lan_signaling: bool = True,
    enable_stun: bool = True,
    allow_tcp: bool = True,
    broker_base_url: str = DEFAULT_NTFY_BASE_URL,
    relay_opt_in: RelayOptInConfig | None = None,
    delta: bool = False,
    ignore_junk: bool = True,
    stream_wrapper_per_attempt: dict[int, Callable[[Any, Any], tuple[Any, Any]]] | None = None,
    udp_idle_timeout: float = 18.0,
) -> ResilientTransferSummary:
    """
    Send a file or folder over Direct-First WAN with automatic self-healing
    reconnect + Protocol v2 bitfield resume on mid-transfer network drops.
    """
    emit = on_status or (lambda msg: logger.info("%s", msg))
    summary = ResilientTransferSummary(completed=False)

    for attempt in range(max_reconnects + 1):
        attempt_ticket = derive_attempt_ticket(ticket, attempt)
        if attempt > 0:
            backoff = min(6.0, 1.0 * attempt)
            emit(f"Connection interrupted — self-healing retry {attempt}/{max_reconnects} in {backoff:.0f}s...")
            await asyncio.sleep(backoff)

        conn: WanConnection | None = None
        try:
            conn = await establish_direct_wan_connection(
                ticket=attempt_ticket,
                is_sender=True,
                enable_https_signaling=enable_https_signaling,
                enable_lan_signaling=enable_lan_signaling,
                enable_stun=enable_stun,
                allow_tcp=allow_tcp,
                broker_base_url=broker_base_url,
                relay_opt_in=relay_opt_in,
                on_status=emit,
                udp_idle_timeout=udp_idle_timeout,
            )

            reader, writer = conn.reader, conn.writer
            if stream_wrapper_per_attempt and attempt in stream_wrapper_per_attempt:
                reader, writer = stream_wrapper_per_attempt[attempt](reader, writer)

            kwargs: dict[str, Any] = {
                "auto_confirm_sas": auto_confirm_sas,
                "stream": (reader, writer),
                "ignore_junk": ignore_junk,
                "path_label": conn.path_label,
            }
            if sas_callback is not None:
                kwargs["sas_callback"] = sas_callback
            if progress_callback is not None:
                kwargs["progress_callback"] = progress_callback
            if on_chat_message is not None:
                kwargs["on_chat_message"] = on_chat_message
            if on_chat_status is not None:
                kwargs["on_chat_status"] = on_chat_status
            if on_chat_ready is not None:
                kwargs["on_chat_ready"] = on_chat_ready
            if delta:
                kwargs["delta"] = True

            await send_file_session(
                "",
                0,
                filepath,
                ticket.pairing_code,
                **kwargs,
            )

            summary.completed = True
            summary.attempts.append(
                TransferAttemptRecord(
                    attempt=attempt,
                    path_label=conn.path_label,
                    transport_kind=conn.transport_kind,
                    rtt_ms=conn.rtt_ms,
                    succeeded=True,
                )
            )
            return summary

        except RETRYABLE_ERRORS as exc:
            summary.attempts.append(
                TransferAttemptRecord(
                    attempt=attempt,
                    path_label=conn.path_label if conn else "CONNECTING",
                    transport_kind=conn.transport_kind if conn else "none",
                    rtt_ms=conn.rtt_ms if conn else 0.0,
                    succeeded=False,
                    error=f"{type(exc).__name__}: {exc}",
                )
            )
            if attempt >= max_reconnects:
                raise
        finally:
            await _close_conn_quietly(conn)
            SignalingChannel.clear_in_process_mailbox(attempt_ticket.mailbox_id)

    return summary


async def direct_standalone_chat(
    ticket: WanTicket,
    *,
    is_host: bool,
    save_dir: str = ".",
    auto_confirm_sas: bool = False,
    stop_event: asyncio.Event | None = None,
    on_sas_prompt: Callable[..., Any] | None = None,
    on_chat_message: Callable[[str], None] | None = None,
    on_chat_status: Callable[[str], None] | None = None,
    on_chat_ready: Callable[..., None] | None = None,
    on_status: Callable[[str], None] | None = None,
    enable_https_signaling: bool = True,
    enable_lan_signaling: bool = True,
    enable_stun: bool = True,
    allow_tcp: bool = True,
    broker_base_url: str = DEFAULT_NTFY_BASE_URL,
    relay_opt_in: RelayOptInConfig | None = None,
    signaling_timeout: float = 45.0,
    udp_idle_timeout: float = 60.0,
) -> None:
    """
    Zero-relay-by-default encrypted Standalone Chat over the 5-Tier Direct-WAN ladder
    (LAN -> IPv6 -> TCP/Role-Reversal -> PRASP Direct UDP -> optional --relay).
    """
    emit = on_status or (lambda _m: None)
    role_tag = "Host" if is_host else "Joiner"
    emit(f"[{role_tag}] Connecting via Direct-WAN (LAN / IPv6 / TCP / PRASP UDP)...")

    conn: WanConnection | None = None
    try:
        conn = await establish_direct_wan_connection(
            ticket=ticket,
            is_sender=not is_host,
            enable_https_signaling=enable_https_signaling,
            enable_lan_signaling=enable_lan_signaling,
            enable_stun=enable_stun,
            allow_tcp=allow_tcp,
            broker_base_url=broker_base_url,
            relay_opt_in=relay_opt_in,
            signaling_timeout=signaling_timeout,
            udp_idle_timeout=udp_idle_timeout,
            on_status=emit,
        )
        emit(f"[{role_tag}] Connected via {conn.path_label} ({conn.rtt_ms:.0f} ms)")

        if is_host:
            kwargs: dict[str, Any] = {
                "path_label": conn.path_label,
                "raise_on_error": True,
            }
            if on_sas_prompt is not None:
                kwargs["sas_callback"] = on_sas_prompt
            if on_chat_message is not None:
                kwargs["on_chat_message"] = on_chat_message
            if on_chat_status is not None:
                kwargs["on_chat_status"] = on_chat_status
            if on_chat_ready is not None:
                kwargs["on_chat_ready"] = on_chat_ready

            await handle_receiver_session(
                conn.reader,
                conn.writer,
                ticket.pairing_code,
                save_dir,
                auto_confirm_sas,
                stop_event,
                **kwargs,
            )
        else:
            kwargs = {
                "host": "",
                "port": 0,
                "filepath": "",
                "pairing_code": ticket.pairing_code,
                "auto_confirm_sas": auto_confirm_sas,
                "stream": (conn.reader, conn.writer),
                "path_label": conn.path_label,
            }
            if stop_event is not None:
                kwargs["cancel_event"] = stop_event
            if on_sas_prompt is not None:
                kwargs["sas_callback"] = on_sas_prompt
            if on_chat_message is not None:
                kwargs["on_chat_message"] = on_chat_message
            if on_chat_status is not None:
                kwargs["on_chat_status"] = on_chat_status
            if on_chat_ready is not None:
                kwargs["on_chat_ready"] = on_chat_ready

            await send_file_session(**kwargs)
    finally:
        await _close_conn_quietly(conn)
        SignalingChannel.clear_in_process_mailbox(ticket.mailbox_id)