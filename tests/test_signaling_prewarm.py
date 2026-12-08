import asyncio
import json

import pytest

from P2Sfer import nat_punch, protocol
from P2Sfer.config import __version__
from P2Sfer.nat_punch import NatProfile
from P2Sfer.signaling import (
    LEGACY_APP_VERSION,
    SignalingChannel,
    WanTicket,
    _IN_PROCESS_BUS,
    decrypt_card,
    derive_signaling_keys,
    encrypt_card,
)
from P2Sfer.wan_direct import NetworkPrewarmCache


def test_network_prewarm_cache_expires_after_ttl_and_drops_stale_ports():
    cache = NetworkPrewarmCache()
    profile = NatProfile(
        mapping_type="EDM_PBA",
        ext_ip="198.51.100.10",
        ext_port=45000,
        ipv6_ip="2001:db8::1",
        dominant_stride=4,
        pba_block_start=44000,
        pba_block_size=512,
    )
    cache.put("192.0.2.10", ["192.0.2.10"], ["2001:db8::1"], profile, now=10.0)

    entry = cache.get("192.0.2.10", now=159.9)
    assert entry is not None
    assert entry.nat_profile.mapping_type == "EDM_PBA"
    assert entry.nat_profile.ext_port == 0
    assert entry.ipv6_udp_available is True
    assert cache.get("192.0.2.10", now=160.0) is None


def test_network_prewarm_cache_invalidates_when_lan_ip_changes():
    cache = NetworkPrewarmCache()
    cache.put("192.0.2.10", ["192.0.2.10"], [], NatProfile(), now=20.0)

    assert cache.get("192.0.2.11", now=21.0) is None
    assert cache.get("192.0.2.10", now=21.0) is None


def test_cached_nat_classification_uses_fresh_external_endpoint(monkeypatch):
    class _Socket:
        def getsockname(self):
            return ("192.0.2.10", 51000)

    monkeypatch.setattr(nat_punch, "_collect_local_lan_ips", lambda: ["192.0.2.10"])
    monkeypatch.setattr(
        nat_punch.socket,
        "getaddrinfo",
        lambda _host, port, *_args: [
            (nat_punch.socket.AF_INET, nat_punch.socket.SOCK_DGRAM, 17, "", ("203.0.113.1", port))
        ],
    )
    monkeypatch.setattr(
        nat_punch,
        "_stun_probe_sync",
        lambda *_args, **_kwargs: ("198.51.100.20", 62000),
    )
    cached = NatProfile(
        mapping_type="EDM_STRIDE",
        ext_ip="198.51.100.10",
        ext_port=45000,
        dominant_stride=6,
    )

    profile = nat_punch._profile_nat_sync(
        _Socket(),
        None,
        cached_profile=cached,
        skip_ipv6_probe=True,
    )

    assert profile.mapping_type == "EDM_STRIDE"
    assert profile.dominant_stride == 6
    assert (profile.ext_ip, profile.ext_port) == ("198.51.100.20", 62000)


@pytest.mark.asyncio
@pytest.mark.parametrize("raise_network_error", [False, True])
async def test_stream_failure_falls_back_to_polling_and_accepts_legacy_card(
    monkeypatch, raise_network_error
):
    ticket = WanTicket.generate("alpha bravo charlie delta echo")
    keys = derive_signaling_keys(ticket)
    peer_token = encrypt_card(
        keys, ticket.mailbox_id, "ANSWER", {"nat": {}, "tcp": []}
    )
    channel = SignalingChannel(
        ticket, "OFFER", enable_https=True, enable_lan_udp=False
    )
    poll_calls = 0

    async def stream(_topic, _on_token, _should_stop):
        if raise_network_error:
            raise OSError("simulated stream disconnect")
        return 429

    def poll(_topic):
        nonlocal poll_calls
        poll_calls += 1
        return 200, [peer_token]

    monkeypatch.setattr(channel, "_https_publish_sync", lambda *_args: 200)
    monkeypatch.setattr(channel, "_https_stream", stream)
    monkeypatch.setattr(channel, "_https_poll_sync", poll)
    try:
        peer_card = await channel.exchange({"tcp": []}, timeout=2.0)
        local_card = decrypt_card(
            keys,
            ticket.mailbox_id,
            "OFFER",
            _IN_PROCESS_BUS[ticket.mailbox_id]["OFFER"],
        )
    finally:
        SignalingChannel.clear_in_process_mailbox(ticket.mailbox_id)

    assert poll_calls >= 1
    assert peer_card["app_ver"] == LEGACY_APP_VERSION
    assert local_card is not None
    assert local_card["app_ver"] == __version__


@pytest.mark.asyncio
async def test_https_stream_closes_writer_when_cancelled(monkeypatch):
    class _Writer:
        closed = False

        def write(self, _data):
            pass

        async def drain(self):
            pass

        def close(self):
            self.closed = True

        async def wait_closed(self):
            pass

    reader = asyncio.StreamReader()
    reader.feed_data(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
    )
    writer = _Writer()

    async def open_connection(*_args, **_kwargs):
        return reader, writer

    monkeypatch.setattr("P2Sfer.signaling.asyncio.open_connection", open_connection)
    channel = SignalingChannel(
        WanTicket.generate("alpha bravo charlie delta echo"),
        "OFFER",
        enable_lan_udp=False,
        http_timeout=1.0,
    )
    task = asyncio.create_task(
        channel._https_stream("topic", lambda _token: None, lambda: False)
    )
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    assert writer.closed is True


@pytest.mark.asyncio
async def test_https_stream_decodes_ntfy_chunked_json_event(monkeypatch):
    class _Writer:
        def write(self, _data):
            pass

        async def drain(self):
            pass

        def close(self):
            pass

        async def wait_closed(self):
            pass

    inner = {"r": "ANSWER", "c": "encrypted-card"}
    event = json.dumps({"message": json.dumps(inner)}).encode()
    body = (
        f"{len(event):X}\r\n".encode()
        + event
        + b"\r\n0\r\n\r\n"
    )
    reader = asyncio.StreamReader()
    reader.feed_data(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + body
    )
    reader.feed_eof()

    async def open_connection(*_args, **_kwargs):
        return reader, _Writer()

    monkeypatch.setattr("P2Sfer.signaling.asyncio.open_connection", open_connection)
    channel = SignalingChannel(
        WanTicket.generate("alpha bravo charlie delta echo"),
        "OFFER",
        enable_lan_udp=False,
    )
    received = []

    status = await channel._https_stream(
        "topic", received.append, lambda: bool(received)
    )

    assert status == 200
    assert received == ["encrypted-card"]


def test_legacy_encrypted_handshake_defaults_to_v310():
    assert protocol._peer_app_version({"verify": "SENDER_OK"}) == "3.1.0"
    assert protocol._peer_app_version({"app_ver": __version__}) == __version__


@pytest.mark.asyncio
async def test_protocol_transfer_accepts_legacy_confirmations_without_app_ver(
    tmp_path, monkeypatch
):
    pairing_code = "alpha bravo charlie delta echo"
    source = tmp_path / "legacy.txt"
    source.write_text("legacy handshake compatibility", encoding="utf-8")
    output_dir = tmp_path / "received"
    output_dir.mkdir()
    done = asyncio.Event()
    send_control = protocol._send_encrypted_control

    async def send_legacy_control(
        writer,
        aesgcm,
        salt,
        session_id,
        seq_num,
        data,
        pkt_type=protocol.PKT_CONTROL,
        write_lock=None,
    ):
        legacy_data = dict(data)
        legacy_data.pop("app_ver", None)
        await send_control(
            writer,
            aesgcm,
            salt,
            session_id,
            seq_num,
            legacy_data,
            pkt_type,
            write_lock,
        )

    monkeypatch.setattr(protocol, "_send_encrypted_control", send_legacy_control)
    server = await asyncio.start_server(
        lambda reader, writer: protocol.handle_receiver_session(
            reader,
            writer,
            pairing_code,
            str(output_dir),
            True,
            done,
        ),
        "127.0.0.1",
        0,
    )
    async with server:
        await protocol.send_file_session(
            "127.0.0.1",
            server.sockets[0].getsockname()[1],
            str(source),
            pairing_code,
            auto_confirm_sas=True,
        )

    assert done.is_set()
    assert (output_dir / "legacy.txt").read_text(encoding="utf-8") == (
        "legacy handshake compatibility"
    )


def test_incompatible_ticket_error_explains_expected_format():
    with pytest.raises(ValueError, match="Unsupported WAN ticket format"):
        WanTicket.parse("not-a-wan-ticket")
