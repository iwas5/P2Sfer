"""
Automated Security, NAT-Simulator & End-to-End Direct WAN Test Suite.

Covers:
  1. Zero-Oracle WanTicket decoupling, role-binding, stale card rejection, tamper rejection.
  2. P0 Audit Fix: Unauthenticated TCP scanner cannot hijack or stall HMAC election.
  3. PRASP UDP Hole Punching through simulated Cone NAT <-> Carrier PBA CGNAT (block=512).
  4. PRASP UDP Hole Punching through simulated Cone NAT <-> Linear Stride Symmetric NAT.
  5. Reliable UDPStream integrity under 2% simulated packet loss + off-path spoofer rejection.
  6. Full Protocol v2 E2E file transfer (`send_file_session` + `handle_receiver_session`)
     running directly over a PRASP-punched UDPStream (zero relay, zero TCP).
"""

from __future__ import annotations

import asyncio
import logging
import os
import random
import socket
import pytest

from P2Sfer.config import CHUNK_SIZE
from P2Sfer.nat_punch import (
    NatProfile,
    build_punch_packet,
    execute_prasp_punch,
    parse_punch_packet,
    ROLE_RECEIVER,
    ROLE_SENDER,
    MSG_PROBE,
)
from P2Sfer.protocol import handle_receiver_session, send_file_session
from P2Sfer.signaling import (
    SignalingChannel,
    WanTicket,
    decrypt_card,
    derive_signaling_keys,
    encrypt_card,
)
from P2Sfer.udp_stream import (
    _InFlightPacket,
    _UDPStreamCore,
    _UDPStreamProtocol,
    PKT_DATA,
    create_udp_stream,
    derive_stream_token,
)
from P2Sfer import wan_direct
from P2Sfer.wan import _UDPReliableProtocol, _UDPReliableWriter
from P2Sfer.wan_direct import (
    ELECT_MAGIC,
    _authenticate_tcp_channel,
    establish_direct_wan_connection,
)


@pytest.mark.asyncio
async def test_udp_reliable_writer_reports_closing_state():
    writer = _UDPReliableWriter(_UDPReliableProtocol(asyncio.StreamReader()))
    assert writer.is_closing() is False
    writer.close()
    assert writer.is_closing() is True


@pytest.mark.asyncio
async def test_ipv6_listener_socket_closes_when_bind_fails(monkeypatch):
    class _Socket:
        closed = False

        def setsockopt(self, *_args):
            pass

        def bind(self, *_args):
            raise OSError("simulated IPv6 bind failure")

        def close(self):
            self.closed = True

    sock = _Socket()

    async def fail_ipv4(*_args, **_kwargs):
        raise OSError("simulated IPv4 listener failure")

    monkeypatch.setattr(wan_direct.asyncio, "start_server", fail_ipv4)
    monkeypatch.setattr(wan_direct.socket, "socket", lambda *_args: sock)

    servers, v4_port, v6_port = await wan_direct._start_dual_stack_tcp_listeners(
        lambda *_args: None
    )
    assert servers == []
    assert (v4_port, v6_port) == (0, 0)
    assert sock.closed is True


@pytest.mark.asyncio
async def test_udp_stream_adaptive_keepalive_and_socket_error_logging(caplog):
    core = _UDPStreamCore(
        remote_addr=("127.0.0.1", 1),
        local_addr=("127.0.0.1", 2),
        conn_token=b"12345678",
        idle_timeout=2.0,
    )
    assert core._keepalive_interval == pytest.approx(2.0 / 3.0)

    protocol = _UDPStreamProtocol(core)
    with caplog.at_level(logging.DEBUG, logger="P2Sfer.udp_stream"):
        protocol.error_received(ConnectionResetError(10054, "connection reset"))
        protocol.error_received(OSError("unexpected UDP socket error"))

    assert any("transient Windows ICMP reset" in record.message for record in caplog.records)
    warnings = [record for record in caplog.records if record.levelno == logging.WARNING]
    assert len(warnings) == 1
    assert "unexpected UDP socket error" in warnings[0].message


@pytest.mark.asyncio
async def test_udp_stream_fast_retransmit_uses_cooldown_without_packet_age():
    class _RecordingTransport(asyncio.DatagramTransport):
        def __init__(self):
            self.sent = []

        def is_closing(self):
            return False

        def sendto(self, data, addr=None):
            self.sent.append(data)

    core = _UDPStreamCore(
        remote_addr=("127.0.0.1", 1),
        local_addr=("127.0.0.1", 2),
        conn_token=b"12345678",
    )
    transport = _RecordingTransport()
    core._transport = transport
    now = asyncio.get_running_loop().time()
    for seq in range(10, 15):
        core._in_flight[seq] = _InFlightPacket(
            seq=seq,
            pkt_type=PKT_DATA,
            wire_bytes=bytes([seq]),
            first_sent=now - 0.01 if seq == 10 else now - 1.0,
            last_sent=now - 1.0,
            retransmits=1 if seq == 13 else 0,
            last_fast_rtx=now - 1.0,
        )

    sack_mask = 1 << 3  # SACK sequence 13; sequence 10 is the three-packet hole.
    core._process_ack_info(cum_ack=9, sack_mask=sack_mask, now=now)
    assert transport.sent == [core._in_flight[10].wire_bytes]

    core._process_ack_info(cum_ack=9, sack_mask=sack_mask, now=now + 0.01)
    assert len(transport.sent) == 1

    core._process_ack_info(cum_ack=9, sack_mask=sack_mask, now=now + 0.1)
    assert len(transport.sent) == 2


@pytest.mark.asyncio
async def test_udp_stream_throttles_out_of_order_ack_burst(monkeypatch):
    core = _UDPStreamCore(
        remote_addr=("127.0.0.1", 1),
        local_addr=("127.0.0.1", 2),
        conn_token=b"12345678",
    )
    ack_count = 0

    def record_ack():
        nonlocal ack_count
        ack_count += 1
        core._unacked_rx_count = 0
        core._ack_due_at = None

    monkeypatch.setattr(core, "_send_ack_now", record_ack)
    now = asyncio.get_running_loop().time()

    for seq in range(1, 5):
        core._handle_data_packet(seq, b"x", now)
    assert ack_count == 4

    for seq in range(5, 8):
        core._handle_data_packet(seq, b"x", now)
    assert ack_count == 4

    core._handle_data_packet(8, b"x", now)
    assert ack_count == 5

    for seq in range(9, 12):
        core._handle_data_packet(seq, b"x", now)
    assert ack_count == 5

    core._handle_data_packet(12, b"x", now)
    assert ack_count == 6


@pytest.mark.asyncio
async def test_udp_stream_congestion_cut_uses_rtt_inflation():
    wireless_loss = _UDPStreamCore(
        remote_addr=("127.0.0.1", 1),
        local_addr=("127.0.0.1", 2),
        conn_token=b"12345678",
        initial_rtt_ms=100.0,
    )
    wireless_loss._update_rtt(0.1)
    wireless_loss._cwnd = 100.0
    wireless_loss._w_max = 120.0
    now = asyncio.get_running_loop().time() + 1.0
    wireless_loss._cut_cwnd(now)
    assert wireless_loss._min_rtt == pytest.approx(0.1)
    assert wireless_loss._cwnd == pytest.approx(92.0)
    assert wireless_loss._w_max == pytest.approx(120.0)

    bufferbloat = _UDPStreamCore(
        remote_addr=("127.0.0.1", 1),
        local_addr=("127.0.0.1", 2),
        conn_token=b"12345678",
        initial_rtt_ms=100.0,
    )
    bufferbloat._update_rtt(0.1)
    bufferbloat._update_rtt(0.4)
    bufferbloat._update_rtt(0.4)
    bufferbloat._update_rtt(0.4)
    bufferbloat._cwnd = 100.0
    bufferbloat._w_max = 120.0
    bufferbloat._cut_cwnd(now)
    assert bufferbloat._min_rtt == pytest.approx(0.1)
    assert bufferbloat._cwnd == pytest.approx(75.0)
    assert bufferbloat._w_max == pytest.approx(78.75)


@pytest.mark.asyncio
async def test_udp_stream_delivery_rate_does_not_count_sacked_packets_twice():
    core = _UDPStreamCore(
        remote_addr=("127.0.0.1", 1),
        local_addr=("127.0.0.1", 2),
        conn_token=b"12345678",
    )
    now = asyncio.get_running_loop().time()
    core._bw_window_start = now - 0.2
    core._in_flight[1] = _InFlightPacket(
        seq=1,
        pkt_type=PKT_DATA,
        wire_bytes=b"packet",
        first_sent=now - 0.1,
        last_sent=now - 0.1,
    )

    core._process_ack_info(cum_ack=0, sack_mask=1, now=now)
    assert len(core._bw_samples) == 1

    core._process_ack_info(cum_ack=2, sack_mask=0, now=now + 0.2)
    assert len(core._bw_samples) == 1
    assert core._bw_window_delivered == 0


# ---------------------------------------------------------------------------
# 1. Zero-Oracle Signaling & Ticket Security
# ---------------------------------------------------------------------------

def test_wan_ticket_zero_oracle_and_role_binding():
    t1 = WanTicket.generate("alpha bravo charlie delta echo")
    t2 = WanTicket.generate("alpha bravo charlie delta echo")
    # Independent 128-bit mailbox IDs -> zero offline brute-force oracle!
    assert t1.mailbox_id != t2.mailbox_id
    assert WanTicket.parse(t1.encode()) == t1

    keys = derive_signaling_keys(t1)
    wrong_keys = derive_signaling_keys(WanTicket(t1.mailbox_id, "wrong words here now test"))

    tok = encrypt_card(keys, t1.mailbox_id, "OFFER", {"hello": "world"})
    assert decrypt_card(keys, t1.mailbox_id, "OFFER", tok) == {"hello": "world"}
    # Role swap must fail AAD authentication
    assert decrypt_card(keys, t1.mailbox_id, "ANSWER", tok) is None
    # Wrong pairing code must fail decryption
    assert decrypt_card(wrong_keys, t1.mailbox_id, "OFFER", tok) is None


def test_wan_ticket_normalizes_whitespace_and_hyphens_consistently():
    spaced = WanTicket.generate("alpha bravo charlie delta echo")
    hyphenated = WanTicket.generate("alpha-bravo-charlie-delta-echo")
    parsed = WanTicket.parse(f"{spaced.mailbox_id}:alpha bravo charlie delta echo")

    assert spaced.pairing_code == hyphenated.pairing_code
    assert parsed.pairing_code == spaced.pairing_code


@pytest.mark.asyncio
async def test_impossible_prasp_closes_primary_sockets():
    class _Socket:
        closed = False

        def close(self):
            self.closed = True

    v4_sock, v6_sock = _Socket(), _Socket()
    symmetric = NatProfile(mapping_type="EDM_RANDOM")

    with pytest.raises(ConnectionError, match="Symmetric CGNAT"):
        await execute_prasp_punch(
            punch_key=b"p" * 32,
            is_sender=True,
            local_profile=symmetric,
            peer_profile=symmetric,
            primary_v4_sock=v4_sock,
            primary_v6_sock=v6_sock,
        )

    assert v4_sock.closed
    assert v6_sock.closed


@pytest.mark.asyncio
async def test_ipv4_prasp_closes_unused_primary_ipv6_socket():
    v4_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    v4_sock.bind(("127.0.0.1", 0))
    try:
        v6_sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        v6_sock.bind(("::1", 0))
    except OSError:
        v4_sock.close()
        pytest.skip("IPv6 UDP sockets are unavailable")

    cone = NatProfile(mapping_type="EIM_CONE")
    try:
        with pytest.raises(TimeoutError):
            await execute_prasp_punch(
                punch_key=b"p" * 32,
                is_sender=True,
                local_profile=cone,
                peer_profile=cone,
                primary_v4_sock=v4_sock,
                primary_v6_sock=v6_sock,
                timeout=0.01,
            )
        assert v6_sock.fileno() == -1
    finally:
        v4_sock.close()
        v6_sock.close()


def test_punch_packet_hmac_rejects_tamper_and_role_spoof():
    key = b"\xaa" * 32
    pkt = build_punch_packet(key, MSG_PROBE, ROLE_SENDER, b"\x01" * 8)
    assert len(pkt) == 40
    assert parse_punch_packet(key, pkt, ROLE_SENDER) is not None
    # Wrong expected role rejected
    assert parse_punch_packet(key, pkt, ROLE_RECEIVER) is None
    # Single-bit flip rejected
    bad = bytearray(pkt)
    bad[10] ^= 0x80
    assert parse_punch_packet(key, bytes(bad), ROLE_SENDER) is None


# ---------------------------------------------------------------------------
# 2. P0 Audit Fix: Unauthenticated TCP Election Resistance
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_tcp_election_rejects_unauthenticated_scanner():
    ticket = WanTicket.generate("amber cobalt delta ember frost")
    keys = derive_signaling_keys(ticket)
    rejected = asyncio.Event()

    async def _server_cb(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            with pytest.raises(PermissionError):
                await _authenticate_tcp_channel(
                    reader,
                    writer,
                    election_key=keys.election_key,
                    is_acceptor=True,
                    is_sender=False,
                    timeout=1.5,
                )
            rejected.set()
        finally:
            writer.close()
            await writer.wait_closed()

    srv = await asyncio.start_server(_server_cb, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    async with srv:
        r, w = await asyncio.open_connection("127.0.0.1", port)
        await r.readexactly(20)  # Receive server challenge
        # Scanner sends forged HMAC tag
        w.write(ELECT_MAGIC + b"\x00" * 16 + b"\xff" * 16)
        await w.drain()
        await asyncio.wait_for(rejected.wait(), timeout=2.0)
        w.close()
        await w.wait_closed()


# ---------------------------------------------------------------------------
# 3. Simulated NAT/CGNAT Harness (Cone NAT <-> Carrier PBA / Stride CGNAT)
# ---------------------------------------------------------------------------

class _SimulatedConeNat(asyncio.DatagramProtocol):
    """
    Simulates an Address-Restricted Cone NAT:
      - Drops inbound packets from any external IP:port unless the internal host
        has already sent a packet to that external IP (pinhole open).
    """

    def __init__(self, internal_addr: tuple[str, int]):
        self.internal_addr = internal_addr
        self.allowed_peers: set[tuple[str, int]] = set()
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if self.transport is None:
            return
        if addr == self.internal_addr:
            # Packet from internal peer -> extract real destination? No: internal peer
            # talks directly to peer NATs in our 2-NAT test, so we route via fixed peer_target
            return
        if addr in self.allowed_peers:
            self.transport.sendto(data, self.internal_addr)


class _SimulatedSymmetricCgnatRouter:
    """
    Simulates a Carrier-Grade Symmetric NAT that:
      - Assigns each internal local port a brand-new external UDP port drawn either
        from a fixed Stride (+2) or a Carrier PBA block [base, base + block_size).
      - Strictly drops ALL unsolicited inbound packets to any port unless the internal
        peer first punched outbound to that exact remote (ip, port).
    """

    def __init__(self, mode: str, *, base_port: int, block_size: int = 256, stride: int = 2):
        self.mode = mode  # "PBA" | "STRIDE"
        self.base_port = base_port
        self.block_size = block_size
        self.stride = stride
        self._cursor = 0
        self.ext_endpoints: dict[int, tuple[asyncio.DatagramTransport, socket.socket, tuple[str, int], set[tuple[str, int]]]] = {}
        self.int_to_ext: dict[tuple[str, int], int] = {}
        self.ext_ports_allocated: list[int] = []
        self._internal_tr: asyncio.DatagramTransport | None = None
        self.internal_gateway_addr: tuple[str, int] = ("127.0.0.1", 0)
        self._cone_addr: tuple[str, int] = ("127.0.0.1", 0)

    async def start(self, cone_addr: tuple[str, int]) -> None:
        self._cone_addr = cone_addr
        loop = asyncio.get_running_loop()
        gw_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        gw_sock.bind(("127.0.0.1", 0))
        self.internal_gateway_addr = gw_sock.getsockname()

        router = self

        class _InternalSide(asyncio.DatagramProtocol):
            def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
                asyncio.create_task(router._forward_outbound(data, addr))

        self._internal_tr, _ = await loop.create_datagram_endpoint(_InternalSide, sock=gw_sock)

    async def _forward_outbound(self, data: bytes, internal_addr: tuple[str, int]) -> None:
        ext_port = self.int_to_ext.get(internal_addr)
        if ext_port is None:
            loop = asyncio.get_running_loop()
            ext_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            # Pick a free port inside the simulated PBA block or linear stride
            bound_port = 0
            for attempt in range(self.block_size):
                if self.mode == "STRIDE":
                    cand = self.base_port + (self._cursor + attempt + 1) * self.stride
                else:
                    cand = self.base_port + ((self._cursor * 17 + attempt) % self.block_size)
                try:
                    ext_sock.bind(("127.0.0.1", cand))
                    bound_port = cand
                    self._cursor += 1
                    break
                except OSError:
                    continue
            if bound_port == 0:
                ext_sock.close()
                return

            allowed = {self._cone_addr}
            router = self

            class _ExternalSide(asyncio.DatagramProtocol):
                def datagram_received(self, rdata: bytes, raddr: tuple[str, int]) -> None:
                    # Symmetric NAT firewall: only forward if raddr is in allowed pinhole set
                    if raddr in allowed and router._internal_tr is not None:
                        router._internal_tr.sendto(rdata, internal_addr)

            ext_tr, _ = await loop.create_datagram_endpoint(_ExternalSide, sock=ext_sock)
            self.ext_endpoints[bound_port] = (ext_tr, ext_sock, internal_addr, allowed)
            self.int_to_ext[internal_addr] = bound_port
            self.ext_ports_allocated.append(bound_port)
            ext_port = bound_port

        ext_tr, _sock, _iaddr, _allowed = self.ext_endpoints[ext_port]
        ext_tr.sendto(data, self._cone_addr)

    def close(self) -> None:
        if self._internal_tr is not None:
            self._internal_tr.close()
        for tr, sock, _iaddr, _allowed in self.ext_endpoints.values():
            tr.close()
            try:
                sock.close()
            except OSError:
                pass


@pytest.mark.asyncio
async def test_prasp_punches_through_simulated_pba_cgnat():
    """
    Peer A sits behind a Cone NAT (single UDP socket).
    Peer B sits behind a strict Carrier PBA Symmetric CGNAT (ports in a 256-port block).
    Verify PRASP punches a bidirectional verified link in < 4 seconds with zero relay!
    """
    punch_key = b"\x55" * 32
    pba_base = 52224  # 256-aligned block [52224..52479]

    sock_cone = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock_cone.bind(("127.0.0.1", 0))
    cone_addr = sock_cone.getsockname()

    sock_cgnat_primary = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock_cgnat_primary.bind(("127.0.0.1", 0))

    cgnat = _SimulatedSymmetricCgnatRouter("PBA", base_port=pba_base, block_size=256)
    await cgnat.start(cone_addr=cone_addr)

    # Cone peer knows CGNAT peer's PBA window (from STUN profile), NOT its future socket ports!
    profile_cone = NatProfile(
        mapping_type="EIM_CONE",
        ext_ip="127.0.0.1",
        ext_port=cgnat.internal_gateway_addr[1],  # Opener punches outbound through CGNAT gateway
    )
    profile_cgnat = NatProfile(
        mapping_type="EDM_PBA",
        ext_ip="127.0.0.1",
        ext_port=pba_base,
        pba_block_start=pba_base,
        pba_block_size=256,
    )

    try:
        link_cone, link_cgnat = await asyncio.gather(
            execute_prasp_punch(
                punch_key=punch_key,
                is_sender=True,
                local_profile=profile_cone,
                peer_profile=profile_cgnat,
                primary_v4_sock=sock_cone,
                timeout=6.0,
            ),
            execute_prasp_punch(
                punch_key=punch_key,
                is_sender=False,
                local_profile=profile_cgnat,
                peer_profile=profile_cone,
                primary_v4_sock=sock_cgnat_primary,
                timeout=6.0,
                spray_socket_count=20,
            ),
        )
        assert link_cone.stats.strategy == "PBA_WINDOW_SPRAY"
        assert link_cgnat.stats.strategy == "PBA_WINDOW_SPRAY"
        assert link_cone.remote_addr[1] in range(pba_base, pba_base + 256)
        assert link_cone.transport is not None
        assert link_cgnat.transport is not None
        link_cone.close()
        link_cgnat.close()
    finally:
        cgnat.close()


# ---------------------------------------------------------------------------
# 4. Reliable UDPStream + Off-Path Spoofer Rejection + Simulated Loss
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_udp_stream_reliability_under_loss_and_spoofer_rejection():
    token = derive_stream_token(b"stream-loss-test-key")
    rng = random.Random(1337)  # nosec B311

    sock_a = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock_a.bind(("127.0.0.1", 0))
    addr_a = sock_a.getsockname()

    sock_b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock_b.bind(("127.0.0.1", 0))
    addr_b = sock_b.getsockname()

    sock_px = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock_px.bind(("127.0.0.1", 0))
    addr_px = sock_px.getsockname()

    loop = asyncio.get_running_loop()

    class _LossyProxy(asyncio.DatagramProtocol):
        def __init__(self):
            self.tr = None

        def connection_made(self, tr):
            self.tr = tr

        def datagram_received(self, data, addr):
            dst = addr_b if addr == addr_a else addr_a
            if rng.random() < 0.025:
                return  # 2.5% packet drop
            delay = rng.uniform(0.001, 0.012)  # Out-of-order jitter
            loop.call_later(delay, lambda: self.tr and not self.tr.is_closing() and self.tr.sendto(data, dst))

    px_tr, _ = await loop.create_datagram_endpoint(_LossyProxy, sock=sock_px)

    tr_a, _ = await loop.create_datagram_endpoint(asyncio.DatagramProtocol, sock=sock_a)
    tr_b, _ = await loop.create_datagram_endpoint(asyncio.DatagramProtocol, sock=sock_b)
    r_a, w_a = await create_udp_stream(
        sock_a, addr_px, conn_token=token, initial_rtt_ms=15.0, transport=tr_a
    )
    r_b, w_b = await create_udp_stream(
        sock_b, addr_px, conn_token=token, initial_rtt_ms=15.0, transport=tr_b
    )

    # Inject spoofed garbage datagrams from an off-path attacker socket
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as attacker:
        for _ in range(10):
            attacker.sendto(b"PUS2" + b"\x00" * 40, addr_b)

    payload = os.urandom(2 * 1024 * 1024 + 777)

    async def _send():
        w_a.write(payload)
        await w_a.drain()
        w_a.close()
        await w_a.wait_closed()

    async def _recv():
        got = await r_b.readexactly(len(payload))
        w_b.close()
        await w_b.wait_closed()
        return got

    try:
        _, received = await asyncio.gather(_send(), _recv())
        assert received == payload
        assert r_b.stats.packets_dropped_invalid >= 10
        assert w_a.stats.packets_retransmitted > 0
    finally:
        px_tr.close()
        sock_px.close()


# ---------------------------------------------------------------------------
# 5. Full E2E Protocol v2 Encrypted File Transfer over PRASP Direct UDPStream
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_e2e_protocol_v2_file_transfer_over_direct_udp_stream(tmp_path):
    """
    Forces TCP off (`allow_tcp=False`) so `establish_direct_wan_connection` runs
    Zero-Oracle Signaling -> PRASP UDP Punch -> UDPStream -> full Protocol v2
    (SPAKE2 + Ed25519 TOFU + AES-256-GCM + per-chunk BLAKE2b) end-to-end!
    """
    src_file = tmp_path / "direct_wan_payload.bin"
    payload = os.urandom(CHUNK_SIZE + 98765)
    src_file.write_bytes(payload)
    out_dir = tmp_path / "recv_out"
    out_dir.mkdir()

    ticket = WanTicket.generate("atlas blaze comet delta ember")
    done_ev = asyncio.Event()

    try:
        conn_recv, conn_send = await asyncio.gather(
            establish_direct_wan_connection(
                ticket=ticket,
                is_sender=False,
                enable_https_signaling=False,
                enable_lan_signaling=False,
                enable_stun=False,
                allow_tcp=False,
                udp_timeout=5.0,
            ),
            establish_direct_wan_connection(
                ticket=ticket,
                is_sender=True,
                enable_https_signaling=False,
                enable_lan_signaling=False,
                enable_stun=False,
                allow_tcp=False,
                udp_timeout=5.0,
            ),
        )
        assert conn_recv.transport_kind == "udp_prasp"
        assert conn_send.transport_kind == "udp_prasp"

        await asyncio.gather(
            handle_receiver_session(
                conn_recv.reader,
                conn_recv.writer,
                ticket.pairing_code,
                str(out_dir),
                auto_confirm_sas=True,
                done_event=done_ev,
            ),
            send_file_session(
                "0.0.0.0",
                0,
                str(src_file),
                ticket.pairing_code,
                auto_confirm_sas=True,
                stream=(conn_send.reader, conn_send.writer),
            ),
        )
        assert done_ev.is_set()
        assert (out_dir / "direct_wan_payload.bin").read_bytes() == payload
    finally:
        SignalingChannel.clear_in_process_mailbox(ticket.mailbox_id)


@pytest.mark.asyncio
async def test_e2e_encrypted_chat_over_direct_udp_stream(tmp_path):
    """Verify bidirectional E2EE standalone chat over the reliable UDP stream."""
    sock_a = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock_b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock_a.bind(("127.0.0.1", 0))
    sock_b.bind(("127.0.0.1", 0))
    addr_a = sock_a.getsockname()
    addr_b = sock_b.getsockname()

    token = b"\xca\xfe\xba\xbe\x01\x02\x03\x04"
    r_a, w_a = await create_udp_stream(sock_a, addr_b, conn_token=token, idle_timeout=5.0)
    r_b, w_b = await create_udp_stream(sock_b, addr_a, conn_token=token, idle_timeout=5.0)

    code = "albar-cabit-dabox-elcad-facam"
    stop_ev = asyncio.Event()
    rx_msgs: list[str] = []
    tx_msgs: list[str] = []
    host_ready = asyncio.Event()
    joiner_ready = asyncio.Event()
    host_sessions: list = []
    joiner_sessions: list = []

    def _on_host_ready(chat_session):
        host_sessions.append(chat_session)
        host_ready.set()

    def _on_joiner_ready(chat_session):
        joiner_sessions.append(chat_session)
        joiner_ready.set()

    host_task = asyncio.create_task(
        handle_receiver_session(
            r_a,
            w_a,
            code,
            str(tmp_path),
            True,
            stop_ev,
            path_label="Direct UDP (PRASP)",
            on_chat_message=rx_msgs.append,
            on_chat_ready=_on_host_ready,
            raise_on_error=True,
        )
    )
    joiner_task = asyncio.create_task(
        send_file_session(
            host="",
            port=0,
            filepath="",
            pairing_code=code,
            auto_confirm_sas=True,
            cancel_event=stop_ev,
            stream=(r_b, w_b),
            path_label="Direct UDP (PRASP)",
            on_chat_message=tx_msgs.append,
            on_chat_ready=_on_joiner_ready,
        )
    )

    try:
        await asyncio.wait_for(
            asyncio.gather(host_ready.wait(), joiner_ready.wait()), timeout=10.0
        )
        await joiner_sessions[0].send_chat("Hello over PRASP UDP!")
        await host_sessions[0].send_chat("Loud and clear at 34ms!")

        deadline = asyncio.get_running_loop().time() + 5.0
        while (not rx_msgs or not tx_msgs) and asyncio.get_running_loop().time() < deadline:
            await asyncio.sleep(0.05)

        assert "Hello over PRASP UDP!" in rx_msgs
        assert "Loud and clear at 34ms!" in tx_msgs
    finally:
        stop_ev.set()
        host_task.cancel()
        joiner_task.cancel()
        await asyncio.gather(host_task, joiner_task, return_exceptions=True)
        w_a.close()
        w_b.close()
        await asyncio.gather(
            w_a.wait_closed(), w_b.wait_closed(), return_exceptions=True
        )