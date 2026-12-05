"""Step 5B Test Suite: RFC 5389 STUN, STP Host Election, Extended WAN Tickets, and Blind Relay E2EE."""

import os
import struct
import socket
import secrets
import asyncio
import threading
import pytest

from p2p_lan.wan import (
    STUN_BINDING_RESPONSE,
    STUN_MAGIC_COOKIE,
    ATTR_MAPPED_ADDRESS,
    ATTR_XOR_MAPPED_ADDRESS,
    NAT_TIER_OPEN_OR_CONE,
    NAT_TIER_SYMMETRIC_CGNAT,
    NAT_TIER_OFFLINE_UNKNOWN,
    NATProfile,
    _build_stun_binding_request,
    _parse_stun_response,
    probe_nat_profile_sync,
    elect_transport_host,
    make_wan_ticket,
    split_wan_ticket,
    wan_send_session,
)
from p2p_lan.relay import (
    RelayServer,
    start_relay,
    make_relay_config,
    new_room_id,
    serve_via_relay,
    RelayAuthError,
)
from p2p_lan.protocol import send_file_session, handle_receiver_session
from p2p_lan.security import generate_pairing_code


def _make_xor_mapped_response(tx_id: bytes, ip_str: str, port: int) -> bytes:
    """Build a synthetic RFC 5389 STUN Binding Response with XOR-MAPPED-ADDRESS."""
    xport = port ^ (STUN_MAGIC_COOKIE >> 16)
    ip_int = struct.unpack("!I", socket.inet_aton(ip_str))[0]
    xip = ip_int ^ STUN_MAGIC_COOKIE
    attr_val = struct.pack("!BBHI", 0x00, 0x01, xport, xip)
    attr = struct.pack("!HH", ATTR_XOR_MAPPED_ADDRESS, len(attr_val)) + attr_val
    hdr = struct.pack("!HHI12s", STUN_BINDING_RESPONSE, len(attr), STUN_MAGIC_COOKIE, tx_id)
    return hdr + attr


def _make_legacy_mapped_response(tx_id: bytes, ip_str: str, port: int) -> bytes:
    """Build a synthetic RFC 5389 STUN Binding Response with legacy MAPPED-ADDRESS."""
    attr_val = struct.pack("!BBH4s", 0x00, 0x01, port, socket.inet_aton(ip_str))
    attr = struct.pack("!HH", ATTR_MAPPED_ADDRESS, len(attr_val)) + attr_val
    hdr = struct.pack("!HHI12s", STUN_BINDING_RESPONSE, len(attr), STUN_MAGIC_COOKIE, tx_id)
    return hdr + attr


def test_stun_packet_roundtrip_xor_and_legacy():
    tx_id = secrets.token_bytes(12)
    req = _build_stun_binding_request(tx_id)
    assert len(req) == 20

    xor_pkt = _make_xor_mapped_response(tx_id, "85.10.20.30", 54321)
    assert _parse_stun_response(xor_pkt, tx_id) == ("85.10.20.30", 54321)

    # Wrong transaction ID must be rejected
    assert _parse_stun_response(xor_pkt, secrets.token_bytes(12)) is None

    leg_pkt = _make_legacy_mapped_response(tx_id, "203.0.113.7", 19302)
    assert _parse_stun_response(leg_pkt, tx_id) == ("203.0.113.7", 19302)


def test_stun_nat_classification_cone_vs_symmetric():
    """Verify Cone NAT (same external port) vs Symmetric CGNAT (different external ports)."""

    def _start_mock_stun(reported_ip: str, reported_port: int):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        stop = threading.Event()

        def _loop():
            sock.settimeout(0.2)
            while not stop.is_set():
                try:
                    data, addr = sock.recvfrom(512)
                    if len(data) >= 20:
                        tx_id = data[8:20]
                        resp = _make_xor_mapped_response(tx_id, reported_ip, reported_port)
                        sock.sendto(resp, addr)
                except socket.timeout:
                    continue
                except OSError:
                    break
            sock.close()

        t = threading.Thread(target=_loop, daemon=True)
        t.start()
        return ("127.0.0.1", port), stop, t

    # Case 1: Both STUN servers report the exact same external IP:Port -> Cone NAT (Tier 1)
    s1, stop1, t1 = _start_mock_stun("85.100.200.1", 40000)
    s2, stop2, t2 = _start_mock_stun("85.100.200.1", 40000)
    try:
        prof_cone = probe_nat_profile_sync(stun_servers=(s1, s2), timeout=0.5, node_id="node-fiber")
        assert prof_cone.nat_tier == NAT_TIER_OPEN_OR_CONE
        assert prof_cone.public_ip == "85.100.200.1"
        assert prof_cone.public_port == 40000
        assert prof_cone.can_accept_direct is True
    finally:
        stop1.set()
        stop2.set()
        t1.join(timeout=1.0)
        t2.join(timeout=1.0)

    # Case 2: STUN servers report different external ports -> Symmetric CGNAT / STC 4G (Tier 3)
    s3, stop3, t3 = _start_mock_stun("100.64.1.99", 51001)
    s4, stop4, t4 = _start_mock_stun("100.64.1.99", 62999)
    try:
        prof_cgnat = probe_nat_profile_sync(stun_servers=(s3, s4), timeout=0.5, node_id="node-4g")
        assert prof_cgnat.nat_tier == NAT_TIER_SYMMETRIC_CGNAT
        assert prof_cgnat.nat_type == "SYMMETRIC_CGNAT"
        assert prof_cgnat.can_accept_direct is False
    finally:
        stop3.set()
        stop4.set()
        t3.join(timeout=1.0)
        t4.join(timeout=1.0)


def test_stp_priority_host_election():
    """Verify STP-style Priority Vector elects Cone NAT over Symmetric CGNAT and breaks ties by node_id."""
    fiber_peer = NATProfile(
        nat_type="ENDPOINT_INDEPENDENT_CONE_NAT",
        nat_tier=NAT_TIER_OPEN_OR_CONE,
        public_ip="85.1.2.3",
        public_port=9999,
        local_ip="192.168.1.10",
        node_id="node-zzz",
    )
    stc_4g_peer = NATProfile(
        nat_type="SYMMETRIC_CGNAT",
        nat_tier=NAT_TIER_SYMMETRIC_CGNAT,
        public_ip="151.254.1.1",
        public_port=55123,
        local_ip="192.168.8.100",
        node_id="node-aaa",
    )

    # Even though node-aaa has a lower lexical ID, fiber_peer has Tier 1 vs Tier 3
    assert elect_transport_host(fiber_peer, stc_4g_peer) == "local"
    assert elect_transport_host(stc_4g_peer, fiber_peer) == "peer"

    # Tie-breaker when both peers have the same NAT tier
    peer_b = NATProfile(
        nat_type="SYMMETRIC_CGNAT",
        nat_tier=NAT_TIER_SYMMETRIC_CGNAT,
        public_ip="151.254.1.2",
        public_port=55124,
        local_ip="192.168.8.101",
        node_id="node-bbb",
    )
    assert elect_transport_host(stc_4g_peer, peer_b) == "local"
    assert elect_transport_host(peer_b, stc_4g_peer) == "peer"


def test_wan_ticket_parsing():
    room = new_room_id()
    code = "alpha-bravo-charlie-delta-echo"

    # Standard ticket
    t_std = make_wan_ticket(room, code)
    assert split_wan_ticket(t_std) == (room, None, None, code)

    # Extended direct-hint ticket
    t_ext = make_wan_ticket(room, code, direct_host="85.10.20.30", direct_port=9999)
    assert split_wan_ticket(t_ext) == (room, "85.10.20.30", 9999, code)

    # Plain LAN code
    assert split_wan_ticket(code) == (None, None, None, code)


@pytest.mark.asyncio
async def test_e2e_wan_transfer_with_direct_fallback_to_relay(tmp_path):
    """
    Simulate a peer behind CGNAT where direct probing to an unreachable IP fails
    and automatically falls back to the blind relay to complete a verified Protocol v2 transfer.
    """
    relay_srv = RelayServer(token="secret-test-token")
    aio_relay, _ = await start_relay(
        host="127.0.0.1", port=0, cert=None, key=None, server=relay_srv
    )
    relay_port = aio_relay.sockets[0].getsockname()[1]

    cfg = make_relay_config(
        f"127.0.0.1:{relay_port}", token="secret-test-token", insecure=True
    )
    room = new_room_id()
    code = generate_pairing_code()

    src_file = tmp_path / "cgnat_payload.bin"
    payload = os.urandom(512 * 1024)  # 512 KiB random payload
    src_file.write_bytes(payload)
    save_dir = tmp_path / "rx_out"
    save_dir.mkdir()

    done_ev = asyncio.Event()

    async def _rx_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        await handle_receiver_session(
            reader,
            writer,
            pairing_code=code,
            save_dir=str(save_dir),
            auto_confirm_sas=True,
            done_event=done_ev,
        )

    rx_task = asyncio.create_task(serve_via_relay(cfg, room, _rx_handler, done_ev))

    try:
        async def _send_fn(target_host: str, target_port: int, stream):
            await send_file_session(
                host=target_host,
                port=target_port,
                filepath=str(src_file),
                pairing_code=code,
                auto_confirm_sas=True,
                stream=stream,
            )

        # Pass an unreachable closed port on 127.0.0.1 so direct probe fails and falls back to relay
        await wan_send_session(
            relay_cfg=cfg,
            room=room,
            direct_host="127.0.0.1",
            direct_port=1,  # Unreachable port -> forces fallback to Blind Relay
            send_session_fn=_send_fn,
            retries=1,
            direct_probe_timeout=0.4,
        )

        await asyncio.wait_for(done_ev.wait(), timeout=10.0)
        received_file = save_dir / "cgnat_payload.bin"
        assert received_file.exists()
        assert received_file.read_bytes() == payload
    finally:
        done_ev.set()
        rx_task.cancel()
        await asyncio.gather(rx_task, return_exceptions=True)
        aio_relay.close()
        await aio_relay.wait_closed()


@pytest.mark.asyncio
async def test_web_companion_portal_upload_and_download(tmp_path):
    """Verify phone companion portal token auth, file download, and streaming PUT upload with BLAKE2b."""
    from p2p_lan.web_portal import WebCompanionPortal
    import hashlib

    share_file = tmp_path / "pc_to_phone.bin"
    share_data = os.urandom(128 * 1024)
    share_file.write_bytes(share_data)

    upload_dir = tmp_path / "phone_uploads"
    upload_dir.mkdir()

    portal = WebCompanionPortal(
        save_dir=str(upload_dir),
        share_path=str(share_file),
        port=0,
        use_https=False,  # raw-socket test speaks plain HTTP
        token="test-secret-token-123",
    )
    await portal.start(host="127.0.0.1")

    try:
        # 1. Invalid token must return 403 Forbidden
        r, w = await asyncio.open_connection("127.0.0.1", portal.port)
        w.write(b"GET /t/wrong-token HTTP/1.1\r\nHost: localhost\r\n\r\n")
        await w.drain()
        resp = await r.read(1024)
        assert b"403 Forbidden" in resp
        w.close()
        await w.wait_closed()

        # 2. Download shared file to phone
        r, w = await asyncio.open_connection("127.0.0.1", portal.port)
        w.write(f"GET /t/{portal.token}/download HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
        await w.drain()
        raw_dl = await r.read()
        w.close()
        await w.wait_closed()
        _, body = raw_dl.split(b"\r\n\r\n", 1)
        assert body == share_data

        # 3. Upload file from phone via PUT with streaming BLAKE2b verification
        phone_payload = os.urandom(256 * 1024)
        expected_b2 = hashlib.blake2b(phone_payload, digest_size=32).hexdigest()
        r, w = await asyncio.open_connection("127.0.0.1", portal.port)
        req_hdr = (
            f"PUT /t/{portal.token}/upload?filename=camera_video.mp4 HTTP/1.1\r\n"
            f"Host: localhost\r\n"
            f"Content-Length: {len(phone_payload)}\r\n\r\n"
        ).encode()
        w.write(req_hdr + phone_payload)
        await w.drain()
        up_resp = await r.read()
        w.close()
        await w.wait_closed()

        assert b"200 OK" in up_resp
        assert expected_b2.encode() in up_resp
        saved_file = upload_dir / "camera_video.mp4"
        assert saved_file.exists()
        assert saved_file.read_bytes() == phone_payload
    finally:
        await portal.stop()