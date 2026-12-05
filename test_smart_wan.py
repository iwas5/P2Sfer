"""
Offline Hostile Network & CGNAT Simulation Suite for Smart-WAN
(Weapon 1 + Weapon 2 + Track A Self-Healing + Track B 4x Multi-Stream Striping + Track D Auto-Relay Fallback).
"""

from __future__ import annotations

import asyncio
import os
import socket
import time
from types import SimpleNamespace
import pytest

from p2p_lan import smart_wan
from p2p_lan.smart_wan import (
    SmartCandidate,
    WIN_MAGIC,
    create_multistream_pair,
    decrypt_signal_card,
    derive_signaling_secrets,
    encrypt_signal_card,
    derive_relay_room_id,
    gather_local_candidates,
    get_lan_ipv4_list,
    MultiStreamWriter,
    race_candidates_happy_eyeballs,
    _dial_and_wait_referee,
    smart_accept_receiver,
    smart_connect_sender,
    smart_receive_file,
    smart_send_file,
)


def test_lan_ipv4_list_uses_discovery_order_and_loopback(monkeypatch):
    monkeypatch.setattr(
        smart_wan,
        "get_all_real_lan_ips",
        lambda include_loopback: ["192.168.1.20", "10.0.0.4"],
    )

    assert get_lan_ipv4_list() == ["192.168.1.20", "10.0.0.4", "127.0.0.1"]
    assert get_lan_ipv4_list(include_loopback_first=True) == [
        "127.0.0.1",
        "192.168.1.20",
        "10.0.0.4",
    ]


def test_local_lan_signal_broadcasts_to_each_subnet(monkeypatch):
    sent = []

    class FakeSocket:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def setsockopt(self, *_args):
            pass

        def sendto(self, packet, address):
            sent.append(address)

    monkeypatch.setattr(smart_wan.socket, "socket", lambda *_args: FakeSocket())
    monkeypatch.setattr(
        smart_wan,
        "get_all_real_lan_ips",
        lambda include_loopback: ["192.168.1.20", "192.168.1.21", "10.0.0.4"],
    )

    smart_wan._publish_local_and_lan_signal("test-topic", "OFFER", "card")

    assert sent == [
        ("127.0.0.1", smart_wan.SIGNAL_UDP_PORT_OFFER),
        ("255.255.255.255", smart_wan.SIGNAL_UDP_PORT_OFFER),
        ("192.168.1.255", smart_wan.SIGNAL_UDP_PORT_OFFER),
        ("10.0.0.255", smart_wan.SIGNAL_UDP_PORT_OFFER),
    ]
    smart_wan._LOCAL_SIGNAL_BUS.pop("test-topic", None)


@pytest.mark.asyncio
async def test_gather_local_candidates_probes_upnp_stun_and_deduplicates(monkeypatch):
    monkeypatch.setattr(
        smart_wan,
        "get_lan_ipv4_list",
        lambda include_loopback_first=False: ["192.168.1.20", "192.168.1.20"],
    )
    monkeypatch.setattr(smart_wan, "get_global_ipv6_list", lambda: ["2001:4860::1"])
    monkeypatch.setattr(smart_wan, "try_upnp_forward_sync", lambda port: "203.0.113.2")

    async def probe_nat_profile(*, bind_port, timeout):
        assert bind_port == 9000
        assert timeout == 1.5
        return SimpleNamespace(public_ip="203.0.113.2", public_port=9001)

    monkeypatch.setattr(smart_wan, "probe_nat_profile", probe_nat_profile)

    candidates = await gather_local_candidates(9000)

    assert smart_wan.SIGNAL_UDP_PORT_ANSWER == 9996
    assert [(candidate.kind, candidate.host, candidate.port) for candidate in candidates] == [
        ("lan", "192.168.1.20", 9000),
        ("ipv6", "2001:4860::1", 9000),
        ("upnp", "203.0.113.2", 9000),
        ("pub", "203.0.113.2", 9001),
    ]


class _MidTransferDropWriter:
    """
    Fault-injecting StreamWriter wrapper that lets the first `drop_after_bytes`
    pass cleanly (so Chunk 0 is persisted on disk in `.part`), then truncates
    the stream mid-flight and closes the socket to simulate a sudden 4G router drop.
    """

    def __init__(self, real_writer, drop_after_bytes: int):
        self._w = real_writer
        self._limit = drop_after_bytes
        self._written = 0
        self._trigger_drop = False
        self.dropped = False

    def write(self, data: bytes | bytearray | memoryview) -> None:
        if self.dropped or self._trigger_drop:
            return
        self._written += len(data)
        if self._written > self._limit:
            self._w.write(bytes(data[:1024]))
            self._trigger_drop = True
            return
        self._w.write(data)

    async def drain(self) -> None:
        if self.dropped:
            raise ConnectionResetError("Simulated mid-transfer network drop")
        await self._w.drain()
        if self._trigger_drop:
            self.dropped = True
            await asyncio.sleep(0.12)
            self._w.close()
            raise ConnectionResetError("Simulated mid-transfer network drop")

    def close(self) -> None:
        self._w.close()

    async def wait_closed(self) -> None:
        await self._w.wait_closed()

    def get_extra_info(self, name: str, default=None):
        return self._w.get_extra_info(name, default)


def test_signaling_crypto_and_role_aad_binding():
    """Verify scrypt derivation, per-attempt channel isolation, and AES-256-GCM role-bound cards."""
    t1, k1 = derive_signaling_secrets("royal-ember-falcon-brook-stone")
    t2, k2 = derive_signaling_secrets("  ROYAL-ember-falcon-brook-stone ")
    assert t1 == t2
    assert k1 == k2

    t_retry1, k_retry1 = derive_signaling_secrets("royal-ember-falcon-brook-stone", attempt=1)
    assert t_retry1 != t1
    assert k_retry1 != k1

    cands = [
        SmartCandidate("pub", "84.235.10.20", 9999),
        SmartCandidate("lan", "192.168.1.50", 9999),
        SmartCandidate("ipv6", "2a02:cb80:1234::1", 9999),
    ]
    offer_card = encrypt_signal_card(k1, "OFFER", cands)

    assert decrypt_signal_card(k1, "ANSWER", offer_card) is None

    _, wrong_key = derive_signaling_secrets("wrong-code-one-two-three")
    assert decrypt_signal_card(wrong_key, "OFFER", offer_card) is None

    tampered = offer_card[:-4] + "AAAA"
    assert decrypt_signal_card(k1, "OFFER", tampered) is None

    dec = decrypt_signal_card(k1, "OFFER", offer_card)
    assert dec is not None
    assert [c.kind for c in dec] == ["lan", "ipv6", "pub"]


def test_relay_room_id_uses_signaling_key_and_full_128_bits():
    pairing_code = "royal-ember-falcon-brook-stone"
    _, sig_key = derive_signaling_secrets(pairing_code)

    room_id = derive_relay_room_id(pairing_code, sig_key=sig_key)

    assert len(room_id) == 32
    assert derive_relay_room_id(pairing_code, sig_key=sig_key) == room_id
    assert derive_relay_room_id(pairing_code, sig_key=b"x" * 32) != room_id
    assert derive_relay_room_id(pairing_code) == room_id


def test_signal_card_expiry_rejects_stale_and_future_cards(monkeypatch):
    _, sig_key = derive_signaling_secrets("royal-ember-falcon-brook-stone")
    now = int(time.time())
    monkeypatch.setattr(smart_wan.time, "time", lambda: now)
    card = encrypt_signal_card(sig_key, "OFFER", [SmartCandidate("lan", "127.0.0.1", 9000)])

    assert decrypt_signal_card(sig_key, "OFFER", card) is not None
    monkeypatch.setattr(smart_wan.time, "time", lambda: now + 301)
    assert decrypt_signal_card(sig_key, "OFFER", card) is None
    monkeypatch.setattr(smart_wan.time, "time", lambda: now - 301)
    assert decrypt_signal_card(sig_key, "OFFER", card) is None


def test_multistream_writer_tunes_every_socket():
    class FakeSocket:
        def __init__(self):
            self.options = []

        def setsockopt(self, *args):
            self.options.append(args)

    class FakeWriter:
        def __init__(self):
            self.sock = FakeSocket()

        def get_extra_info(self, name):
            return self.sock if name == "socket" else None

    writers = [FakeWriter() for _ in range(4)]

    MultiStreamWriter(writers)

    assert all(
        (socket.IPPROTO_TCP, socket.TCP_NODELAY, 1) in writer.sock.options
        and (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1) in writer.sock.options
        for writer in writers
    )


@pytest.mark.asyncio
async def test_receiver_referee_waits_for_final_role_reversal_commit():
    token = b"election-token12"
    commits = []
    committed = asyncio.Event()

    async def accept_role_reversal(reader, writer):
        assert await reader.readexactly(20) == WIN_MAGIC + token
        writer.write(WIN_MAGIC)
        await writer.drain()
        commits.append(await reader.readexactly(4))
        committed.set()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(accept_role_reversal, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    win_state = {"claimed": False}
    try:
        candidate, reader, writer = await _dial_and_wait_referee(
            SmartCandidate("lan", "127.0.0.1", port),
            is_receiver_referee=True,
            referee_lock=asyncio.Lock(),
            win_state=win_state,
            auth_token=token,
        )
        await asyncio.wait_for(committed.wait(), timeout=1.0)
        assert candidate.kind == "reverse"
        assert win_state["claimed"]
        assert commits == [WIN_MAGIC]
        writer.close()
        await writer.wait_closed()
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_happy_eyeballs_prefers_fast_candidate_over_blackhole():
    """Simulate a blackholed public IPv4 candidate at index 0 and a fast LAN candidate at index 1."""
    stalled_srv = await asyncio.start_server(lambda r, w: asyncio.sleep(10), "127.0.0.1", 0)
    stalled_port = stalled_srv.sockets[0].getsockname()[1]

    async def _fast_referee(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        writer.write(WIN_MAGIC)
        await writer.drain()
        ack = await reader.readexactly(4)
        assert ack == WIN_MAGIC
        writer.close()
        await writer.wait_closed()

    fast_srv = await asyncio.start_server(_fast_referee, "127.0.0.1", 0)
    fast_port = fast_srv.sockets[0].getsockname()[1]

    t0 = asyncio.get_running_loop().time()
    win_cand, reader, writer = await race_candidates_happy_eyeballs(
        [
            SmartCandidate("pub", "127.0.0.1", stalled_port),
            SmartCandidate("lan", "127.0.0.1", fast_port),
        ],
        is_receiver_referee=False,
        stagger=0.15,
        per_cand_timeout=2.5,
    )
    elapsed = asyncio.get_running_loop().time() - t0
    assert win_cand.kind == "lan"
    assert win_cand.port == fast_port
    assert elapsed < 0.9

    writer.close()
    await writer.wait_closed()
    stalled_srv.close()
    fast_srv.close()
    await stalled_srv.wait_closed()
    await fast_srv.wait_closed()


@pytest.mark.asyncio
async def test_offline_direct_lan_discovery_and_race():
    """Test 100% offline connection using only a 5-word code over local signaling."""
    code = "alpha-bravo-charlie-delta-echo"
    recv_task = asyncio.create_task(
        smart_accept_receiver(code, enable_https=False, enable_upnp=False)
    )
    send_task = asyncio.create_task(
        smart_connect_sender(code, enable_https=False, enable_upnp=False)
    )

    (r_reader, r_writer, r_label), (s_reader, s_writer, s_label) = await asyncio.wait_for(
        asyncio.gather(recv_task, send_task), timeout=5.0
    )
    assert "LAN" in r_label
    assert "LAN" in s_label

    s_writer.write(b"DIRECT-LAN-OK")
    await s_writer.drain()
    assert await r_reader.readexactly(13) == b"DIRECT-LAN-OK"

    s_writer.close()
    r_writer.close()
    await s_writer.wait_closed()
    await r_writer.wait_closed()


@pytest.mark.asyncio
async def test_hostile_cgnat_receiver_triggers_automatic_role_reversal():
    """Simulate Receiver behind strict STC 4G Symmetric CGNAT -> Automatic Role-Reversal."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tmp_sock:
        tmp_sock.bind(("127.0.0.1", 0))
        closed_cgnat_port = tmp_sock.getsockname()[1]

    code = "falcon-storm-river-stone-ember"
    recv_task = asyncio.create_task(
        smart_accept_receiver(
            code,
            enable_https=False,
            enable_upnp=False,
            override_candidates=[SmartCandidate("pub", "127.0.0.1", closed_cgnat_port)],
        )
    )
    send_task = asyncio.create_task(
        smart_connect_sender(
            code,
            enable_https=False,
            enable_upnp=False,
        )
    )

    (r_reader, r_writer, r_label), (s_reader, s_writer, s_label) = await asyncio.wait_for(
        asyncio.gather(recv_task, send_task), timeout=6.0
    )
    assert "Role-Reversal" in r_label
    assert "Role-Reversal" in s_label

    s_writer.write(b"SENDER-TO-CGNAT-RECEIVER")
    await s_writer.drain()
    assert await r_reader.readexactly(24) == b"SENDER-TO-CGNAT-RECEIVER"

    r_writer.write(b"CGNAT-RECEIVER-ACK")
    await r_writer.drain()
    assert await s_reader.readexactly(18) == b"CGNAT-RECEIVER-ACK"

    s_writer.close()
    r_writer.close()
    await s_writer.wait_closed()
    await r_writer.wait_closed()


@pytest.mark.asyncio
async def test_e2e_protocol_v2_file_transfer_over_cgnat_role_reversal(tmp_path):
    """Full E2E Protocol v2 file transfer over a Role-Reversal CGNAT connection."""
    from p2p_lan.protocol import handle_receiver_session, send_file_session

    src_file = tmp_path / "cgnat_reversed_payload.bin"
    payload = os.urandom(512 * 1024 + 777)
    src_file.write_bytes(payload)
    out_dir = tmp_path / "downloads"
    out_dir.mkdir()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tmp_sock:
        tmp_sock.bind(("127.0.0.1", 0))
        closed_cgnat_port = tmp_sock.getsockname()[1]

    code = "tiger-maple-cloud-spark-north"
    done_ev = asyncio.Event()

    async def _run_cgnat_receiver():
        r_reader, r_writer, r_label = await smart_accept_receiver(
            code,
            enable_https=False,
            enable_upnp=False,
            override_candidates=[SmartCandidate("pub", "127.0.0.1", closed_cgnat_port)],
        )
        assert "Role-Reversal" in r_label
        await handle_receiver_session(
            r_reader, r_writer, code, str(out_dir), True, done_ev
        )

    async def _run_open_sender():
        s_reader, s_writer, s_label = await smart_connect_sender(
            code,
            enable_https=False,
            enable_upnp=False,
        )
        assert "Role-Reversal" in s_label
        await send_file_session(
            host="127.0.0.1",
            port=0,
            filepath=str(src_file),
            pairing_code=code,
            auto_confirm_sas=True,
            stream=(s_reader, s_writer),
        )

    await asyncio.wait_for(
        asyncio.gather(_run_cgnat_receiver(), _run_open_sender()),
        timeout=15.0,
    )
    assert done_ev.is_set()
    delivered = out_dir / "cgnat_reversed_payload.bin"
    assert delivered.exists()
    assert delivered.read_bytes() == payload


@pytest.mark.asyncio
async def test_self_healing_auto_reconnect_mid_transfer_switches_to_cgnat_role_reversal(tmp_path):
    """
    Track A Simulation:
    10 MB transfer drops mid-flight during Chunk 1 on Direct LAN, Receiver switches to
    strict CGNAT, and both sides automatically self-heal on Attempt #1 via Role-Reversal.
    """
    src_file = tmp_path / "self_healing_10mb.bin"
    payload = os.urandom(10 * 1024 * 1024 + 999)
    src_file.write_bytes(payload)
    out_dir = tmp_path / "downloads"
    out_dir.mkdir()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tmp_sock:
        tmp_sock.bind(("127.0.0.1", 0))
        closed_cgnat_port = tmp_sock.getsockname()[1]

    code = "phoenix-healing-river-oak-storm"
    recv_overrides = {
        1: [SmartCandidate("pub", "127.0.0.1", closed_cgnat_port)],
    }
    send_wrappers = {
        0: lambda r, w: (r, _MidTransferDropWriter(w, drop_after_bytes=4_500_000)),
    }

    recv_paths, send_paths = await asyncio.wait_for(
        asyncio.gather(
            smart_receive_file(
                code,
                save_dir=str(out_dir),
                auto_confirm_sas=True,
                max_auto_reconnects=3,
                enable_https=False,
                enable_upnp=False,
                parallel_streams=4,
                override_candidates_per_attempt=recv_overrides,
            ),
            smart_send_file(
                str(src_file),
                code,
                auto_confirm_sas=True,
                max_auto_reconnects=3,
                enable_https=False,
                enable_upnp=False,
                parallel_streams=4,
                stream_wrapper_per_attempt=send_wrappers,
            ),
        ),
        timeout=25.0,
    )

    assert len(recv_paths) == 2
    assert len(send_paths) == 2
    assert "LAN" in send_paths[0] and "[4x Multi-Stream]" in send_paths[0]
    assert "Role-Reversal" in send_paths[1] and "[4x Multi-Stream]" in send_paths[1]
    assert "Role-Reversal" in recv_paths[1] and "[4x Multi-Stream]" in recv_paths[1]

    delivered = out_dir / "self_healing_10mb.bin"
    assert delivered.exists()
    assert delivered.read_bytes() == payload


@pytest.mark.asyncio
async def test_multistream_striping_and_out_of_order_reassembly():
    """
    Track B Unit Test:
    Verify MultiStreamWriter slices 8 MB into 64 KiB stripes across 4 sockets and
    MultiStreamReader reassembles them with 100% byte-exact order.
    """
    srv_streams: list[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = []
    ready_ev = asyncio.Event()

    async def _on_conn(r: asyncio.StreamReader, w: asyncio.StreamWriter):
        srv_streams.append((r, w))
        if len(srv_streams) == 4:
            ready_ev.set()

    srv = await asyncio.start_server(_on_conn, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]

    cli_streams: list[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = []
    for _ in range(4):
        cr, cw = await asyncio.open_connection("127.0.0.1", port)
        cli_streams.append((cr, cw))

    await asyncio.wait_for(ready_ev.wait(), timeout=2.0)

    cli_r, cli_w = create_multistream_pair(cli_streams, stripe_size=64 * 1024)
    srv_r, srv_w = create_multistream_pair(srv_streams, stripe_size=64 * 1024)

    assert cli_w.num_streams == 4
    assert srv_r.num_streams == 4

    blob = os.urandom(8 * 1024 * 1024 + 517)
    cli_w.write(blob[:3_500_000])
    cli_w.write(blob[3_500_000:])
    await cli_w.drain()

    reassembled = await srv_r.readexactly(len(blob))
    assert reassembled == blob

    cli_w.close()
    srv_w.close()
    await cli_w.wait_closed()
    await srv_w.wait_closed()
    srv.close()


@pytest.mark.asyncio
async def test_e2e_4x_multistream_file_transfer_over_cgnat_role_reversal(tmp_path):
    """
    Track B End-to-End Integration Test:
    Receiver is behind strict CGNAT (inbound blocked).
    Smart-WAN establishes a Role-Reversal connection, upgrades it to 4 parallel TCP streams
    (`WAN Direct (Role-Reversal) [4x Multi-Stream]`), and transfers an 8 MB file via Protocol v2.
    """
    src_file = tmp_path / "multistream_cgnat_8mb.bin"
    payload = os.urandom(8 * 1024 * 1024 + 1234)
    src_file.write_bytes(payload)
    out_dir = tmp_path / "downloads"
    out_dir.mkdir()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tmp_sock:
        tmp_sock.bind(("127.0.0.1", 0))
        closed_cgnat_port = tmp_sock.getsockname()[1]

    code = "quantum-stripe-falcon-river-oak"
    recv_overrides = {
        0: [SmartCandidate("pub", "127.0.0.1", closed_cgnat_port)],
    }

    recv_paths, send_paths = await asyncio.wait_for(
        asyncio.gather(
            smart_receive_file(
                code,
                save_dir=str(out_dir),
                auto_confirm_sas=True,
                enable_https=False,
                enable_upnp=False,
                parallel_streams=4,
                override_candidates_per_attempt=recv_overrides,
            ),
            smart_send_file(
                str(src_file),
                code,
                auto_confirm_sas=True,
                enable_https=False,
                enable_upnp=False,
                parallel_streams=4,
            ),
        ),
        timeout=20.0,
    )

    assert recv_paths == ["WAN Direct (Role-Reversal) [4x Multi-Stream]"]
    assert send_paths == ["WAN Direct (Role-Reversal) [4x Multi-Stream]"]

    delivered = out_dir / "multistream_cgnat_8mb.bin"
    assert delivered.exists()
    assert delivered.read_bytes() == payload


@pytest.mark.asyncio
async def test_auto_relay_fallback_when_both_sides_behind_strict_cgnat(tmp_path):
    """
    Track D Simulation:
    Both Receiver and Sender are behind strict Symmetric CGNAT with no reachable direct IP/port.
    Smart-WAN detects stalled direct candidates, automatically falls back to Blind Relay room,
    and completes 100% Protocol v2 transfer using only the 5-word pairing code.
    """
    from p2p_lan.smart_wan import SmartRelayConfig

    rooms: dict[str, list[tuple[asyncio.StreamReader, asyncio.StreamWriter]]] = {}
    room_evs: dict[str, asyncio.Event] = {}

    async def _mock_relay(r: asyncio.StreamReader, w: asyncio.StreamWriter):
        try:
            line = await r.readline()
            parts = line.decode("ascii").strip().split()
            if len(parts) >= 2 and parts[0] == "JOIN":
                room = parts[1]
                if room not in rooms:
                    rooms[room] = [(r, w)]
                    ev = asyncio.Event()
                    room_evs[room] = ev
                    await ev.wait()
                else:
                    peer_r, peer_w = rooms[room].pop()
                    w.write(b"MATCH\n")
                    peer_w.write(b"MATCH\n")
                    await asyncio.gather(w.drain(), peer_w.drain())
                    room_evs[room].set()

                    async def pipe(src, dst):
                        try:
                            while True:
                                b = await src.read(64 * 1024)
                                if not b:
                                    break
                                dst.write(b)
                                await dst.drain()
                        except Exception:
                            return
                        finally:
                            dst.close()

                    await asyncio.gather(pipe(r, peer_w), pipe(peer_r, w))
        except Exception:
            w.close()

    srv = await asyncio.start_server(_mock_relay, "127.0.0.1", 0)
    relay_port = srv.sockets[0].getsockname()[1]
    relay_cfg = SmartRelayConfig(host="127.0.0.1", port=relay_port, insecure=True)

    with (
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s1,
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s2,
    ):
        s1.bind(("127.0.0.1", 0))
        s2.bind(("127.0.0.1", 0))
        p1 = s1.getsockname()[1]
        p2 = s2.getsockname()[1]

    src_file = tmp_path / "dual_cgnat_file.bin"
    payload = os.urandom(256 * 1024 + 42)
    src_file.write_bytes(payload)
    out_dir = tmp_path / "downloads"
    out_dir.mkdir()

    code = "echo-shadow-river-stone-storm"
    recv_paths, send_paths = await asyncio.wait_for(
        asyncio.gather(
            smart_receive_file(
                code,
                save_dir=str(out_dir),
                auto_confirm_sas=True,
                enable_https=False,
                enable_upnp=False,
                parallel_streams=1,
                relay_cfg=relay_cfg,
                override_candidates_per_attempt={0: [SmartCandidate("pub", "127.0.0.1", p1)]},
            ),
            smart_send_file(
                str(src_file),
                code,
                auto_confirm_sas=True,
                enable_https=False,
                enable_upnp=False,
                parallel_streams=1,
                relay_cfg=relay_cfg,
                override_candidates_per_attempt={0: [SmartCandidate("pub", "127.0.0.1", p2)]},
            ),
        ),
        timeout=15.0,
    )

    assert "WAN Blind Relay" in recv_paths[0]
    assert "WAN Blind Relay" in send_paths[0]
    assert (out_dir / "dual_cgnat_file.bin").read_bytes() == payload
    srv.close()