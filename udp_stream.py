"""
Reliable, Paced, SACK-Enabled UDP Stream Transport (Research Track 3).

Wraps a NAT-punched UDP socket from `nat_punch.py` into a drop-in
`(UDPStreamReader, UDPStreamWriter)` pair compatible with `protocol.py`'s
`send_file_session(..., stream=...)` and `handle_receiver_session(reader, writer, ...)`.

Key Properties:
  - Pure Python stdlib (zero C extensions; safe under Windows Smart App Control).
  - 1,230-byte UDP payloads (58B header + <=1,172B data) fit within IPv6's 1,280-byte minimum MTU,
    including UDP and IPv6 headers, avoiding IP fragmentation on that path.
  - 256-bit Selective ACK (SACK) bitmap + Fast Retransmit + RFC 6298 SRTT/RTO + AIMD cwnd.
  - Bounded RAM via receive-window flow control (`rwnd`) and TX high-water backpressure.
  - Automatic 5s PING/PONG keepalives to help preserve mobile CGNAT pinholes
    during SAS prompts or long Delta Sync hashing phases.
  - Off-path spoofing immunity via strict peer address matching + 8-byte `conn_token`.
  - Zero duplicate encryption (`protocol.py` already runs SPAKE2 + AES-256-GCM + BLAKE2b).
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import socket
import struct
import time
from collections import deque
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger("p2p_lan.udp_stream")

STREAM_MAGIC = b"PUS3"
HDR_STRUCT = struct.Struct("!4s8sBBHHIIQQQQ")
HDR_SIZE = HDR_STRUCT.size  # 58 bytes (includes 256-bit SACK bitmap)
MAX_PAYLOAD = 1172          # 58 + 1172 = 1230 B; plus IPv6/UDP headers totals 1,278 B (< 1,280 B MTU).

PKT_DATA = 1
PKT_ACK = 2
PKT_FIN = 3
PKT_FIN_ACK = 4
PKT_PING = 5
PKT_PONG = 6
PKT_RST = 7

# Flow control & memory bounds (keeps per-session RAM flat and aligned with 4 MiB chunks)
TX_HIGH_WATER_BYTES = 4 * 1024 * 1024     # 4 MiB TX queue backpressure threshold
RX_MAX_READY_BYTES = 8 * 1024 * 1024      # 8 MiB unread RX buffer target
RX_MAX_OOO_PACKETS = 1536                 # ~1.8 MiB max out-of-order reorder buffer
COMPACT_THRESHOLD = 512 * 1024            # Compact bytearray cursor every 512 KiB

# Congestion, pacing & timing defaults
INITIAL_CWND = 64.0
MIN_CWND = 24.0
MAX_CWND = 1024.0
INITIAL_SSTHRESH = 512.0
MIN_RTO = 0.20
MAX_RTO = 2.50
ACK_EVERY_N_PACKETS = 12
DELAYED_ACK_SECONDS = 0.005
PACING_MIN_BURST = 24.0
PACING_MAX_BURST = 64.0
KEEPALIVE_INTERVAL = 5.0
DEFAULT_IDLE_TIMEOUT = 18.0
UDP_SOCK_BUF_BYTES = 4 * 1024 * 1024


def derive_stream_token(punch_key: bytes) -> bytes:
    """Derive an 8-byte connection token from the session punch_key for off-path filtering."""
    return hmac.new(punch_key, b"p2p-udp-stream-token-v2", hashlib.sha256).digest()[:8]


@dataclass
class _InFlightPacket:
    seq: int
    pkt_type: int
    wire_bytes: bytes | bytearray
    first_sent: float
    last_sent: float
    retransmits: int = 0
    sacked: bool = False
    last_fast_rtx: float = 0.0


@dataclass
class UDPStreamStats:
    bytes_sent: int = 0
    bytes_received: int = 0
    packets_sent: int = 0
    packets_retransmitted: int = 0
    packets_received: int = 0
    packets_dropped_invalid: int = 0
    srtt_ms: float = 0.0
    cwnd_packets: float = INITIAL_CWND


class _UDPStreamProtocol(asyncio.DatagramProtocol):
    def __init__(self, core: "_UDPStreamCore") -> None:
        self._core = core

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._core._on_transport_ready(transport)  # type: ignore[arg-type]

    def datagram_received(self, data: bytes, addr: tuple[Any, ...]) -> None:
        self._core._on_datagram(data, (str(addr[0]), int(addr[1])))

    def error_received(self, exc: Exception) -> None:
        if isinstance(exc, ConnectionResetError):
            logger.debug("UDPStream ignoring transient Windows ICMP reset: %s", exc)
            return
        logger.warning("UDPStream socket error: %s", exc)

    def connection_lost(self, exc: Exception | None) -> None:
        self._core._on_transport_lost(exc)


class _UDPStreamCore:
    """Shared state machine backing both UDPStreamReader and UDPStreamWriter."""

    def __init__(
        self,
        remote_addr: tuple[str, int],
        local_addr: tuple[str, int],
        conn_token: bytes,
        initial_rtt_ms: float = 40.0,
        idle_timeout: float = DEFAULT_IDLE_TIMEOUT,
    ) -> None:
        if len(conn_token) != 8:
            raise ValueError("conn_token must be exactly 8 bytes.")
        self.remote_addr = (str(remote_addr[0]), int(remote_addr[1]))
        self.local_addr = (str(local_addr[0]), int(local_addr[1]))
        self.conn_token = conn_token
        self.idle_timeout = idle_timeout
        self._keepalive_interval = min(KEEPALIVE_INTERVAL, max(0.4, idle_timeout / 3.0))
        self.stats = UDPStreamStats()

        self._transport: asyncio.DatagramTransport | None = None
        self._closed = False
        self._local_closing = False
        self._error: Exception | None = None

        # TX state
        self._tx_buf = bytearray()
        self._tx_offset = 0
        self._next_tx_seq = 0
        self._in_flight: dict[int, _InFlightPacket] = {}
        self._fin_sent_seq: int | None = None
        self._fin_acked = False
        self._tx_drain_ev = asyncio.Event()
        self._tx_drain_ev.set()
        self._tx_wake_ev = asyncio.Event()
        self._unsacked_count = 0
        self._pace_tokens = PACING_MIN_BURST
        self._pace_last_ts = time.monotonic()

        # Congestion control & RTT estimation (RFC 6298)
        self._cwnd = INITIAL_CWND
        self._ssthresh = INITIAL_SSTHRESH
        self._peer_rwnd = RX_MAX_OOO_PACKETS
        self._srtt = max(0.01, initial_rtt_ms / 1000.0)
        self._min_rtt: float | None = None
        self._w_max = INITIAL_CWND
        self._bw_window_start = time.monotonic()
        self._bw_window_delivered = 0
        self._bw_samples: deque[float] = deque(maxlen=6)
        self._rttvar = self._srtt * 0.5
        self._rto = max(MIN_RTO, min(MAX_RTO, self._srtt * 3.0))
        self._last_congestion_cut = 0.0

        # RX state
        self._rx_next_seq = 0
        self._rx_ooo: dict[int, bytes] = {}
        self._rx_ready = bytearray()
        self._rx_offset = 0
        self._peer_fin_seq: int | None = None
        self._rx_eof = False
        self._rx_data_ev = asyncio.Event()

        # Delayed ACK & Keepalive timers
        self._unacked_rx_count = 0
        self._ack_due_at: float | None = None
        now = time.monotonic()
        self._last_rx_time = now
        self._last_ping_time = now

        self._fin_done_ev = asyncio.Event()
        self._data_flushed_ev = asyncio.Event()
        self._closed_ev = asyncio.Event()
        self._loop_task: asyncio.Task[None] | None = None

    def start(self) -> None:
        self._loop_task = asyncio.create_task(self._maintenance_loop())

    def _on_transport_ready(self, transport: asyncio.DatagramTransport) -> None:
        self._transport = transport

    def _on_transport_lost(self, exc: Exception | None) -> None:
        if exc is not None and self._error is None and not self._fin_acked:
            self._error = exc
        self._closed = True
        self._rx_eof = True
        self._rx_data_ev.set()
        self._tx_drain_ev.set()
        self._fin_done_ev.set()
        self._data_flushed_ev.set()
        self._closed_ev.set()

    # ----- Buffer Helpers -----

    def _tx_pending_bytes(self) -> int:
        return len(self._tx_buf) - self._tx_offset

    def _has_pending_data(self) -> bool:
        if self._tx_pending_bytes() > 0:
            return True
        return any(p.pkt_type == PKT_DATA for p in self._in_flight.values())

    def _rx_ready_bytes(self) -> int:
        return len(self._rx_ready) - self._rx_offset

    def _compact_tx(self) -> None:
        if self._tx_offset >= COMPACT_THRESHOLD:
            del self._tx_buf[: self._tx_offset]
            self._tx_offset = 0
        elif self._tx_offset == len(self._tx_buf):
            self._tx_buf.clear()
            self._tx_offset = 0

    def _compact_rx(self) -> None:
        if self._rx_offset >= COMPACT_THRESHOLD:
            del self._rx_ready[: self._rx_offset]
            self._rx_offset = 0
        elif self._rx_offset == len(self._rx_ready):
            self._rx_ready.clear()
            self._rx_offset = 0

    def _compute_local_rwnd(self) -> int:
        free_ready = max(0, RX_MAX_READY_BYTES - self._rx_ready_bytes())
        free_ooo = max(0, RX_MAX_OOO_PACKETS - len(self._rx_ooo))
        return min(65535, free_ready // MAX_PAYLOAD, free_ooo)

    def _build_sack_words(self) -> tuple[int, int, int, int]:
        if not self._rx_ooo:
            return (0, 0, 0, 0)
        base = self._rx_next_seq + 1
        w0 = w1 = w2 = w3 = 0
        for s in self._rx_ooo:
            diff = s - base
            if 0 <= diff < 256:
                if diff < 64:
                    w0 |= 1 << diff
                elif diff < 128:
                    w1 |= 1 << (diff - 64)
                elif diff < 192:
                    w2 |= 1 << (diff - 128)
                else:
                    w3 |= 1 << (diff - 192)
        return (w0, w1, w2, w3)

    def _pack_frame(self, pkt_type: int, seq: int, payload: bytes = b"") -> bytes:
        rwnd = self._compute_local_rwnd()
        s0, s1, s2, s3 = self._build_sack_words()
        hdr = HDR_STRUCT.pack(
            STREAM_MAGIC,
            self.conn_token,
            pkt_type,
            0,
            len(payload),
            rwnd,
            seq,
            self._rx_next_seq,
            s0,
            s1,
            s2,
            s3,
        )
        return hdr + payload if payload else hdr

    def _pack_data_from_tx_buf(self, seq: int, start: int, take: int) -> bytearray:
        """Single-allocation DATA frame builder avoiding double payload copies."""
        rwnd = self._compute_local_rwnd()
        s0, s1, s2, s3 = self._build_sack_words()
        buf = bytearray(HDR_SIZE + take)
        HDR_STRUCT.pack_into(
            buf,
            0,
            STREAM_MAGIC,
            self.conn_token,
            PKT_DATA,
            0,
            take,
            rwnd,
            seq,
            self._rx_next_seq,
            s0,
            s1,
            s2,
            s3,
        )
        buf[HDR_SIZE:] = self._tx_buf[start : start + take]
        return buf

    def _send_raw(self, data: bytes | bytearray) -> bool:
        if self._transport is None or self._transport.is_closing():
            return False
        try:
            self._transport.sendto(data, self.remote_addr)
            self.stats.packets_sent += 1
            return True
        except OSError as exc:
            logger.debug("UDPStream sendto failed: %s", exc)
            return False

    def _send_ack_now(self) -> None:
        self._unacked_rx_count = 0
        self._ack_due_at = None
        self._send_raw(self._pack_frame(PKT_ACK, self._next_tx_seq))

    # ----- Inbound Packet Processing -----

    def _on_datagram(self, data: bytes, addr: tuple[str, int]) -> None:
        if self._closed or len(data) < HDR_SIZE:
            self.stats.packets_dropped_invalid += 1
            return
        if addr[0] != self.remote_addr[0] or addr[1] != self.remote_addr[1]:
            self.stats.packets_dropped_invalid += 1
            return

        (
            magic,
            tok,
            pkt_type,
            _flags,
            plen,
            peer_rwnd,
            seq,
            cum_ack,
            s0,
            s1,
            s2,
            s3,
        ) = HDR_STRUCT.unpack_from(data, 0)
        if magic != STREAM_MAGIC or tok != self.conn_token:
            self.stats.packets_dropped_invalid += 1
            return
        if HDR_SIZE + plen != len(data) or plen > MAX_PAYLOAD:
            self.stats.packets_dropped_invalid += 1
            return

        now = time.monotonic()
        self._last_rx_time = now
        self.stats.packets_received += 1
        self._peer_rwnd = peer_rwnd

        # Every valid incoming packet piggybacks cum_ack + 256-bit SACK + rwnd
        self._process_ack_info(cum_ack, (s0, s1, s2, s3), now)

        if pkt_type == PKT_DATA:
            payload = data[HDR_SIZE:]
            self._handle_data_packet(seq, payload, now)
        elif pkt_type == PKT_ACK:
            pass
        elif pkt_type == PKT_FIN:
            self._handle_fin_packet(seq)
        elif pkt_type == PKT_FIN_ACK:
            self._fin_acked = True
            if self._fin_sent_seq is not None:
                popped = self._in_flight.pop(self._fin_sent_seq, None)
                if popped is not None and not popped.sacked:
                    self._unsacked_count = max(0, self._unsacked_count - 1)
            self._fin_done_ev.set()
        elif pkt_type == PKT_PING:
            self._send_raw(self._pack_frame(PKT_PONG, seq))
        elif pkt_type == PKT_PONG:
            pass
        elif pkt_type == PKT_RST:
            self._error = ConnectionResetError("Peer reset UDP stream.")
            self._rx_eof = True
            self._rx_data_ev.set()
            self._tx_drain_ev.set()
            self._fin_done_ev.set()
            self._data_flushed_ev.set()
            self._tx_wake_ev.set()

        self._pump_tx(now)

    def _update_rtt(self, sample_s: float) -> None:
        sample_s = max(0.001, min(3.0, sample_s))
        if self._min_rtt is None or sample_s < self._min_rtt:
            self._min_rtt = sample_s
        self._rttvar = 0.75 * self._rttvar + 0.25 * abs(self._srtt - sample_s)
        self._srtt = 0.875 * self._srtt + 0.125 * sample_s
        self._rto = max(MIN_RTO, min(MAX_RTO, self._srtt + max(0.05, 4.0 * self._rttvar)))
        self.stats.srtt_ms = round(self._srtt * 1000.0, 2)

    def _record_delivered(self, count: int, now: float) -> None:
        if count <= 0:
            return
        self._bw_window_delivered += count
        dt = now - self._bw_window_start
        if dt >= max(0.05, self._srtt):
            self._bw_samples.append(self._bw_window_delivered / dt)
            self._bw_window_start = now
            self._bw_window_delivered = 0

    def _estimated_bdp_packets(self) -> float | None:
        if not self._bw_samples:
            return None
        est_pps = max(self._bw_samples)
        base_rtt = self._min_rtt if self._min_rtt is not None else self._srtt
        return max(MIN_CWND, est_pps * base_rtt)

    def _is_queue_inflated(self) -> bool:
        if self._min_rtt is None:
            return False
        return self._srtt > max(self._min_rtt * 1.85, self._min_rtt + 0.045)

    def _cut_cwnd(self, now: float) -> None:
        # At most one multiplicative adjustment per RTT
        if now - self._last_congestion_cut < max(0.04, self._srtt):
            return
        self._w_max = max(self._w_max, self._cwnd)
        bdp = self._estimated_bdp_packets()

        if self._is_queue_inflated():
            target = self._cwnd * 0.75
            if bdp is not None:
                target = min(target, bdp * 0.90)
            self._w_max = max(MIN_CWND, target * 1.05)
        else:
            target = self._cwnd * 0.92
            if bdp is not None:
                target = max(target, bdp * 1.15)

        self._cwnd = max(MIN_CWND, min(MAX_CWND, target))
        self._ssthresh = self._cwnd
        self._last_congestion_cut = now
        self.stats.cwnd_packets = round(self._cwnd, 1)

    def _process_ack_info(
        self,
        cum_ack: int,
        sack_mask: tuple[int, int, int, int] | int | None = None,
        now: float = 0.0,
        *,
        sack_words: tuple[int, int, int, int] | None = None,
    ) -> None:
        if not self._in_flight:
            return
        if sack_words is not None:
            sack_mask = sack_words
        if isinstance(sack_mask, int):
            sack_mask = (sack_mask & ((1 << 64) - 1), 0, 0, 0)
        if sack_mask is None:
            sack_mask = (0, 0, 0, 0)

        has_sack = (sack_mask[0] | sack_mask[1] | sack_mask[2] | sack_mask[3]) != 0
        acked_count = 0
        # 1. Cumulative ACK clears everything strictly below cum_ack
        to_pop: list[int] = []
        for s in self._in_flight:
            if s < cum_ack:
                to_pop.append(s)
            else:
                break

        last_clean_pkt: _InFlightPacket | None = None
        for s in to_pop:
            pkt = self._in_flight.pop(s)
            if not pkt.sacked:
                acked_count += 1
                self._unsacked_count = max(0, self._unsacked_count - 1)
                if pkt.retransmits == 0:
                    last_clean_pkt = pkt
            if self._fin_sent_seq is not None and s == self._fin_sent_seq:
                self._fin_acked = True
                self._fin_done_ev.set()

        if (
            last_clean_pkt is not None
            and not has_sack
            and len(to_pop) <= ACK_EVERY_N_PACKETS + 4
        ):
            self._update_rtt(now - last_clean_pkt.first_sent)

        # 2. Apply 256-bit SACK bitmap
        highest_sacked = -1
        newly_sacked = 0
        if has_sack:
            base = cum_ack + 1
            for word_idx, word in enumerate(sack_mask):
                if not word:
                    continue
                word_base = base + (word_idx << 6)
                while word:
                    lsb = word & -word
                    bit = lsb.bit_length() - 1
                    word ^= lsb
                    s_seq = word_base + bit
                    pkt = self._in_flight.get(s_seq)
                    if pkt is not None and not pkt.sacked:
                        pkt.sacked = True
                        self._unsacked_count = max(0, self._unsacked_count - 1)
                        newly_sacked += 1
                        if pkt.retransmits == 0:
                            self._update_rtt(now - pkt.first_sent)
                    if s_seq > highest_sacked:
                        highest_sacked = s_seq

        # 3. Record delivery rate & grow congestion window (Westwood+ / BBR-Lite)
        delivered = acked_count + newly_sacked
        self._record_delivered(delivered, now)
        if delivered > 0:
            bdp = self._estimated_bdp_packets()
            probe_target = self._w_max if bdp is None else max(self._w_max, bdp * 1.25)
            if self._cwnd < self._ssthresh:
                self._cwnd = min(MAX_CWND, self._cwnd + delivered)
            elif self._cwnd < probe_target:
                self._cwnd = min(MAX_CWND, self._cwnd + (delivered * 0.25))
            elif not self._is_queue_inflated():
                self._cwnd = min(
                    MAX_CWND, self._cwnd + (16.0 * delivered / max(1.0, self._cwnd))
                )
            else:
                self._cwnd = min(
                    MAX_CWND, self._cwnd + (2.0 * delivered / max(1.0, self._cwnd))
                )
            self.stats.cwnd_packets = round(self._cwnd, 1)

        # 4. SACK Fast Retransmit for holes with >= 3 higher SACKed packets
        if highest_sacked >= 0:
            rtx_budget = 12
            min_rtx_gap = max(0.05, self._srtt * 1.25)
            for seq, pkt in self._in_flight.items():
                if rtx_budget <= 0 or seq >= highest_sacked:
                    break
                if pkt.sacked:
                    continue
                if (
                    (highest_sacked - seq) >= 3
                    and (now - pkt.last_fast_rtx) >= min_rtx_gap
                ):
                    if self._send_raw(pkt.wire_bytes):
                        pkt.last_sent = now
                        pkt.last_fast_rtx = now
                        pkt.retransmits += 1
                        self.stats.packets_retransmitted += 1
                        rtx_budget -= 1
                        self._cut_cwnd(now)

        self._update_drain_state()
        if not self._has_pending_data():
            self._data_flushed_ev.set()

    def _handle_data_packet(self, seq: int, payload: bytes, now: float) -> None:
        if seq < self._rx_next_seq:
            # Duplicate packet -> peer missed our ACK; re-ACK promptly
            self._send_ack_now()
            return

        if seq == self._rx_next_seq:
            self._rx_ready.extend(payload)
            self.stats.bytes_received += len(payload)
            self._rx_next_seq += 1

            while self._rx_next_seq in self._rx_ooo:
                buffered = self._rx_ooo.pop(self._rx_next_seq)
                self._rx_ready.extend(buffered)
                self.stats.bytes_received += len(buffered)
                self._rx_next_seq += 1

            if self._peer_fin_seq is not None and self._rx_next_seq >= self._peer_fin_seq:
                self._rx_eof = True
                self._send_raw(self._pack_frame(PKT_FIN_ACK, self._peer_fin_seq))

            self._rx_data_ev.set()
            self._unacked_rx_count += 1
            if self._unacked_rx_count >= ACK_EVERY_N_PACKETS or self._rx_ooo:
                self._send_ack_now()
            elif self._ack_due_at is None:
                self._ack_due_at = now + DELAYED_ACK_SECONDS
            return

        # Out-of-order future packet -> store within bounded window and SACK promptly
        if seq - self._rx_next_seq < RX_MAX_OOO_PACKETS and len(self._rx_ooo) < RX_MAX_OOO_PACKETS:
            if seq not in self._rx_ooo:
                self._rx_ooo[seq] = payload

        self._unacked_rx_count += 1
        if len(self._rx_ooo) <= 4 or self._unacked_rx_count >= 4:
            self._send_ack_now()
        elif self._ack_due_at is None:
            self._ack_due_at = now + DELAYED_ACK_SECONDS

    def _handle_fin_packet(self, seq: int) -> None:
        self._peer_fin_seq = seq
        if self._rx_next_seq >= seq:
            self._rx_eof = True
            self._rx_data_ev.set()
            self._send_raw(self._pack_frame(PKT_FIN_ACK, seq))
        else:
            # Still missing packets before FIN -> send SACK immediately so peer fills the gap
            self._send_ack_now()

    # ----- Outbound Pumping & Backpressure -----

    def _update_drain_state(self) -> None:
        queued = self._tx_pending_bytes() + (len(self._in_flight) * MAX_PAYLOAD)
        if queued <= TX_HIGH_WATER_BYTES or self._closed or self._error is not None:
            self._tx_drain_ev.set()
        else:
            self._tx_drain_ev.clear()

    def _refill_pace_tokens(self, now: float) -> None:
        dt = now - self._pace_last_ts
        if dt <= 0.0:
            return
        # Pacing gain 1.30x allows smooth window growth while preventing micro-burst router drops
        rate_pps = max(600.0, (self._cwnd / max(0.005, self._srtt)) * 1.30)
        burst_cap = max(PACING_MIN_BURST, min(PACING_MAX_BURST, self._cwnd * 0.25))
        self._pace_tokens = min(burst_cap, self._pace_tokens + (dt * rate_pps))
        self._pace_last_ts = now

    def _pump_tx(self, now: float) -> None:
        if self._closed or self._error is not None or self._transport is None:
            return

        self._refill_pace_tokens(now)
        eff_window = max(1, min(int(self._cwnd), max(1, self._peer_rwnd)))
        max_inflight_cap = eff_window + 256

        while (
            self._unsacked_count < eff_window
            and len(self._in_flight) < max_inflight_cap
            and self._pace_tokens >= 1.0
            and self._tx_pending_bytes() > 0
        ):
            take = min(MAX_PAYLOAD, self._tx_pending_bytes())
            seq = self._next_tx_seq
            wire = self._pack_data_from_tx_buf(seq, self._tx_offset, take)
            if not self._send_raw(wire):
                break
            self._tx_offset += take
            self._next_tx_seq += 1
            self._pace_tokens -= 1.0
            self.stats.bytes_sent += take
            self._in_flight[seq] = _InFlightPacket(
                seq=seq,
                pkt_type=PKT_DATA,
                wire_bytes=wire,
                first_sent=now,
                last_sent=now,
            )
            self._unsacked_count += 1

        self._compact_tx()

        # Send FIN once all buffered payload bytes are queued into in-flight packets
        if (
            self._local_closing
            and self._fin_sent_seq is None
            and self._tx_pending_bytes() == 0
        ):
            fin_seq = self._next_tx_seq
            self._next_tx_seq += 1
            self._fin_sent_seq = fin_seq
            wire = self._pack_frame(PKT_FIN, fin_seq)
            self._send_raw(wire)
            self._in_flight[fin_seq] = _InFlightPacket(
                seq=fin_seq,
                pkt_type=PKT_FIN,
                wire_bytes=wire,
                first_sent=now,
                last_sent=now,
            )
            self._unsacked_count += 1

        self._update_drain_state()

    async def _maintenance_loop(self) -> None:
        """Handles delayed ACKs, RTO retransmissions, CGNAT keepalives, and idle timeouts."""
        try:
            while not self._closed:
                now = time.monotonic()

                # 1. Idle timeout check
                if now - self._last_rx_time >= self.idle_timeout:
                    self._error = TimeoutError(
                        f"UDP stream timed out after {self.idle_timeout:.1f}s of silence."
                    )
                    self._rx_eof = True
                    self._rx_data_ev.set()
                    self._tx_drain_ev.set()
                    self._fin_done_ev.set()
                    self._data_flushed_ev.set()
                    break

                # 2. Delayed ACK flush
                if self._ack_due_at is not None and now >= self._ack_due_at:
                    self._send_ack_now()

                # 3. CGNAT Pinhole Keepalive PING
                if (now - self._last_rx_time >= self._keepalive_interval) and (
                    now - self._last_ping_time >= self._keepalive_interval
                ):
                    self._send_raw(self._pack_frame(PKT_PING, self._next_tx_seq))
                    self._last_ping_time = now

                # 4. RTO Retransmission Sweep (bounded to the 256-bit SACK horizon)
                rto_triggered = False
                if self._in_flight:
                    oldest_seq = next(iter(self._in_flight))
                    sack_horizon = oldest_seq + 256
                    rto_budget = 12
                    for seq, pkt in list(self._in_flight.items()):
                        if rto_budget <= 0 or seq > sack_horizon:
                            break
                        if pkt.sacked:
                            continue
                        pkt_rto = min(MAX_RTO, self._rto * (1.5 ** min(pkt.retransmits, 4)))
                        if now - pkt.last_sent >= pkt_rto:
                            if self._send_raw(pkt.wire_bytes):
                                pkt.last_sent = now
                                pkt.retransmits += 1
                                self.stats.packets_retransmitted += 1
                                rto_budget -= 1
                                rto_triggered = True
                if rto_triggered:
                    self._cut_cwnd(now)

                # 5. Pump any newly freed window (or zero-window probe if rwnd == 0)
                if self._peer_rwnd == 0 and self._tx_pending_bytes() > 0:
                    if now - self._last_ping_time >= 0.15:
                        self._send_raw(self._pack_frame(PKT_PING, self._next_tx_seq))
                        self._last_ping_time = now
                else:
                    self._pump_tx(now)

                self._tx_wake_ev.clear()
                try:
                    tick_s = 0.002 if self._tx_pending_bytes() > 0 else 0.005
                    await asyncio.wait_for(self._tx_wake_ev.wait(), timeout=tick_s)
                except asyncio.TimeoutError:
                    pass
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.debug("UDPStream maintenance loop exited with error: %s", exc)
            if self._error is None:
                self._error = exc
            self._rx_eof = True
            self._rx_data_ev.set()
            self._tx_drain_ev.set()
            self._fin_done_ev.set()
            self._data_flushed_ev.set()

    # ----- Public Stream Operations -----

    def write(self, data: bytes | bytearray | memoryview) -> None:
        if self._local_closing or self._closed:
            raise ConnectionResetError("Cannot write to closing UDP stream.")
        if self._error is not None:
            raise ConnectionResetError(str(self._error)) from self._error
        if not data:
            return
        self._tx_buf.extend(data)
        self._pump_tx(time.monotonic())
        self._tx_wake_ev.set()

    async def drain(self) -> None:
        if self._error is not None:
            raise ConnectionResetError(str(self._error)) from self._error
        if self._closed:
            raise ConnectionResetError("UDP stream is closed.")
        self._pump_tx(time.monotonic())
        await self._tx_drain_ev.wait()
        if self._error is not None:
            raise ConnectionResetError(str(self._error)) from self._error

    async def readexactly(self, n: int) -> bytes:
        if n < 0:
            raise ValueError("readexactly size cannot be less than zero.")
        if n == 0:
            return b""

        while self._rx_ready_bytes() < n:
            if self._error is not None:
                partial = bytes(self._rx_ready[self._rx_offset :])
                self._rx_ready.clear()
                self._rx_offset = 0
                raise asyncio.IncompleteReadError(partial, n) from self._error
            if self._rx_eof:
                partial = bytes(self._rx_ready[self._rx_offset :])
                self._rx_ready.clear()
                self._rx_offset = 0
                raise asyncio.IncompleteReadError(partial, n)
            self._rx_data_ev.clear()
            await self._rx_data_ev.wait()

        out = bytes(self._rx_ready[self._rx_offset : self._rx_offset + n])
        self._rx_offset += n
        self._compact_rx()
        return out

    async def read(self, n: int = -1) -> bytes:
        if n == 0:
            return b""
        while self._rx_ready_bytes() == 0:
            if self._error is not None:
                raise self._error
            if self._rx_eof:
                return b""
            self._rx_data_ev.clear()
            await self._rx_data_ev.wait()

        avail = self._rx_ready_bytes()
        take = avail if n < 0 else min(n, avail)
        out = bytes(self._rx_ready[self._rx_offset : self._rx_offset + take])
        self._rx_offset += take
        self._compact_rx()
        return out

    def request_close(self) -> None:
        if self._local_closing:
            return
        self._local_closing = True
        self._pump_tx(time.monotonic())
        self._tx_wake_ev.set()

    async def wait_closed(self, graceful_timeout: float = 2.0) -> None:
        self.request_close()

        # Phase 1: Finish delivering all buffered & in-flight DATA (guarded by idle_timeout)
        while not self._closed and self._error is None and self._has_pending_data():
            self._data_flushed_ev.clear()
            if not self._has_pending_data() or self._closed or self._error is not None:
                break
            await self._data_flushed_ev.wait()

        # Phase 2: All DATA is ACKed; wait briefly for graceful FIN_ACK
        if not self._closed and self._error is None and not self._fin_acked:
            try:
                await asyncio.wait_for(self._fin_done_ev.wait(), timeout=graceful_timeout)
            except asyncio.TimeoutError:
                logger.debug("UDPStream graceful FIN timed out; closing transport.")

        self._closed = True
        if self._loop_task is not None and not self._loop_task.done():
            self._loop_task.cancel()
            await asyncio.gather(self._loop_task, return_exceptions=True)

        if self._transport is not None and not self._transport.is_closing():
            self._transport.close()
        self._closed_ev.set()


class UDPStreamReader:
    """`asyncio.StreamReader`-compatible reader over a punched UDP socket."""

    def __init__(self, core: _UDPStreamCore) -> None:
        self._core = core

    async def readexactly(self, n: int) -> bytes:
        return await self._core.readexactly(n)

    async def read(self, n: int = -1) -> bytes:
        return await self._core.read(n)

    def at_eof(self) -> bool:
        return self._core._rx_eof and self._core._rx_ready_bytes() == 0

    @property
    def stats(self) -> UDPStreamStats:
        return self._core.stats


class UDPStreamWriter:
    """`asyncio.StreamWriter`-compatible writer over a punched UDP socket."""

    def __init__(self, core: _UDPStreamCore) -> None:
        self._core = core

    def write(self, data: bytes | bytearray | memoryview) -> None:
        self._core.write(data)

    def writelines(self, lines) -> None:
        for line in lines:
            self._core.write(line)

    async def drain(self) -> None:
        await self._core.drain()

    def is_closing(self) -> bool:
        return self._core._local_closing or self._core._closed

    def close(self) -> None:
        self._core.request_close()

    async def wait_closed(self) -> None:
        await self._core.wait_closed()

    def get_extra_info(self, name: str, default: Any = None) -> Any:
        if name == "peername":
            return self._core.remote_addr
        if name == "sockname":
            return self._core.local_addr
        # Intentionally return None for "socket" so TCP-specific helpers skip TCP_NODELAY/KEEPIDLE
        if name == "socket":
            return None
        return default

    @property
    def stats(self) -> UDPStreamStats:
        return self._core.stats


async def create_udp_stream(
    sock: socket.socket,
    remote_addr: tuple[str, int],
    *,
    conn_token: bytes,
    initial_rtt_ms: float = 40.0,
    idle_timeout: float = DEFAULT_IDLE_TIMEOUT,
    transport: asyncio.DatagramTransport | None = None,
) -> tuple[UDPStreamReader, UDPStreamWriter]:
    """
    Attach a reliable SACK-enabled UDP stream to an already-punched UDP socket.
    If `transport` is provided, swaps its protocol in-place to avoid reattaching
    the socket on Windows IOCP. Caller transfers ownership of the socket and
    transport to the returned stream pair.
    """
    sock.setblocking(False)
    for opt in (socket.SO_SNDBUF, socket.SO_RCVBUF):
        try:
            sock.setsockopt(socket.SOL_SOCKET, opt, UDP_SOCK_BUF_BYTES)
        except OSError as exc:
            logger.debug("UDP socket buffer tuning (%s) skipped: %s", opt, exc)

    local_raw = sock.getsockname()
    local_addr = (str(local_raw[0]), int(local_raw[1]))

    core = _UDPStreamCore(
        remote_addr=remote_addr,
        local_addr=local_addr,
        conn_token=conn_token,
        initial_rtt_ms=initial_rtt_ms,
        idle_timeout=idle_timeout,
    )
    loop = asyncio.get_running_loop()
    protocol = _UDPStreamProtocol(core)
    if transport is None:
        await loop.create_datagram_endpoint(lambda: protocol, sock=sock)
    else:
        if transport.is_closing():
            raise ConnectionError("The punched UDP transport is already closing.")
        transport.set_protocol(protocol)
        protocol.connection_made(transport)
    core.start()
    return UDPStreamReader(core), UDPStreamWriter(core)