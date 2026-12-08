"""Automated security & feature verification for v3.0 upgrades (Smart-WAN P0/P3 & Web Portal P1/Peers/Bridge)."""

from __future__ import annotations

import asyncio
import json
import socket
import time
import urllib.parse
import pytest

import os
from P2Sfer.smart_wan import (
    STRIPE_SIZE,
    WIN_MAGIC,
    MultiStreamReader,
    MultiStreamWriter,
    smart_accept_receiver,
    smart_connect_sender,
)
from P2Sfer import web_portal
from P2Sfer.web_portal import (
    PORTAL_MAX_FAILED_AUTH,
    WebCompanionPortal,
    get_preferred_wifi_ip,
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


async def _raw_http_request(
    port: int,
    method: str,
    target: str,
    body: bytes = b"",
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        hdrs = {"Host": f"127.0.0.1:{port}", "Connection": "close"}
        if body:
            hdrs["Content-Length"] = str(len(body))
        if headers:
            hdrs.update(headers)
        head_lines = [f"{method} {target} HTTP/1.1"] + [f"{k}: {v}" for k, v in hdrs.items()]
        writer.write(("\r\n".join(head_lines) + "\r\n\r\n").encode("iso-8859-1") + body)
        await writer.drain()

        raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
        lines = raw_head.decode("iso-8859-1").split("\r\n")
        status = int(lines[0].split(" ")[1])
        resp_hdrs: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                resp_hdrs[k.strip().lower()] = v.strip()
        if "content-length" in resp_hdrs:
            resp_body = await asyncio.wait_for(
                reader.readexactly(int(resp_hdrs["content-length"])), timeout=5.0
            )
        else:
            resp_body = await asyncio.wait_for(reader.read(), timeout=5.0)
        return status, resp_hdrs, resp_body
    finally:
        writer.close()
        await writer.wait_closed()


# ---------------------------------------------------------------------------
# Smart-WAN Hardening Tests (P0 & P3)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_p0_unauthenticated_win_magic_cannot_hijack_receiver():
    """P0: A stray peer sending public WIN_MAGIC with a bad election token must be dropped without burning the receiver."""
    port = _free_port()
    code = "albar-cabit-dabox-elcad-facam"

    rx_task = asyncio.create_task(
        smart_accept_receiver(
            code,
            listen_port=port,
            timeout=10.0,
            enable_https=False,
            enable_upnp=False,
            parallel_streams=1,
        )
    )
    await asyncio.sleep(0.25)

    # Attacker connects and replays WIN_MAGIC with forged 16-byte token
    atk_r, atk_w = await asyncio.open_connection("127.0.0.1", port)
    try:
        greeting = await asyncio.wait_for(atk_r.readexactly(4), timeout=2.0)
        assert greeting == WIN_MAGIC
        atk_w.write(WIN_MAGIC + (b"\x00" * 16))
        await atk_w.drain()
        # Receiver must reject and close attacker socket
        tail = await asyncio.wait_for(atk_r.read(16), timeout=2.0)
        assert tail == b""
    finally:
        atk_w.close()
        await atk_w.wait_closed()

    assert not rx_task.done(), "Receiver must stay alive after rejecting an unauthenticated peer."

    # Legitimate sender now connects cleanly
    tx_r, tx_w, tx_label = await smart_connect_sender(
        code, timeout=10.0, enable_https=False, enable_upnp=False, parallel_streams=1
    )
    rx_r, rx_w, rx_label = await rx_task
    try:
        tx_w.write(b"p0-verified")
        await tx_w.drain()
        assert await asyncio.wait_for(rx_r.readexactly(11), timeout=3.0) == b"p0-verified"
        assert "LAN" in tx_label or "Role-Reversal" in tx_label
        assert rx_label
    finally:
        tx_w.close()
        rx_w.close()
        await asyncio.gather(tx_w.wait_closed(), rx_w.wait_closed(), return_exceptions=True)


@pytest.mark.asyncio
async def test_p0_slow_attacker_does_not_starve_legitimate_sender():
    """P0: Network I/O occurs outside win_lock, so a stalled socket cannot block the legitimate sender."""
    port = _free_port()
    code = "albit-cabox-dacad-elcam-facap"

    rx_task = asyncio.create_task(
        smart_accept_receiver(
            code,
            listen_port=port,
            timeout=10.0,
            enable_https=False,
            enable_upnp=False,
            parallel_streams=1,
        )
    )
    await asyncio.sleep(0.25)

    # Open a stalling attacker socket that reads WIN_MAGIC and never replies
    stall_r, stall_w = await asyncio.open_connection("127.0.0.1", port)
    await asyncio.wait_for(stall_r.readexactly(4), timeout=2.0)

    t0 = time.monotonic()
    tx_r, tx_w, _ = await smart_connect_sender(
        code, timeout=10.0, enable_https=False, enable_upnp=False, parallel_streams=1
    )
    rx_r, rx_w, _ = await rx_task
    elapsed = time.monotonic() - t0

    try:
        assert elapsed < 1.8, f"Stalled attacker delayed pairing by {elapsed:.2f}s (win_lock held during I/O?)"
    finally:
        stall_w.close()
        tx_w.close()
        rx_w.close()
        await asyncio.gather(
            stall_w.wait_closed(), tx_w.wait_closed(), rx_w.wait_closed(), return_exceptions=True
        )


@pytest.mark.asyncio
async def test_p3_multistream_ready_buffer_bounded_backpressure():
    """P3: MultiStreamReader._ready_buf enforces max_ready_bytes cap under a slow consumer without data loss."""
    accepted: list[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = []
    ready = asyncio.Event()

    async def _on_conn(r: asyncio.StreamReader, w: asyncio.StreamWriter):
        accepted.append((r, w))
        if len(accepted) == 2:
            ready.set()

    srv = await asyncio.start_server(_on_conn, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]

    ms_reader: MultiStreamReader | None = None
    ms_writer: MultiStreamWriter | None = None
    w_task: asyncio.Task | None = None

    try:
        c1 = await asyncio.open_connection("127.0.0.1", port)
        c2 = await asyncio.open_connection("127.0.0.1", port)
        await asyncio.wait_for(ready.wait(), timeout=3.0)

        cap_bytes = 256 * 1024  # 256 KiB test cap
        ms_reader = MultiStreamReader([accepted[0][0], accepted[1][0]], max_ready_bytes=cap_bytes)
        ms_writer = MultiStreamWriter([c1[1], c2[1]], stripe_size=64 * 1024)

        payload = b"A1B2C3D4" * (256 * 1024)  # 2 MiB

        async def _writer_job():
            for off in range(0, len(payload), 64 * 1024):
                ms_writer.write(payload[off : off + 64 * 1024])
                await ms_writer.drain()

        w_task = asyncio.create_task(_writer_job())
        await asyncio.sleep(0.15)

        assert len(ms_reader._ready_buf) <= cap_bytes + (2 * 64 * 1024)

        received = await asyncio.wait_for(ms_reader.readexactly(len(payload)), timeout=10.0)
        await asyncio.wait_for(w_task, timeout=10.0)
        assert received == payload
    finally:
        if w_task is not None and not w_task.done():
            w_task.cancel()
            await asyncio.gather(w_task, return_exceptions=True)
        if ms_reader is not None:
            ms_reader.cancel_workers()
            await ms_reader.wait_workers()
        if ms_writer is not None:
            ms_writer.close()
            await ms_writer.wait_closed()
        for _, w in accepted:
            w.close()
        if accepted:
            await asyncio.gather(*(w.wait_closed() for _, w in accepted), return_exceptions=True)
        srv.close()
        await srv.wait_closed()

# ---------------------------------------------------------------------------
# Web Portal Hardening & Multi-PC Bridge Tests (P1, RFC 5987, Peers, Chat)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_p1_portal_128bit_token_and_bruteforce_lockout(tmp_path):
    """P1: Portal issues 128-bit URL token, 6-digit PIN, and locks out (HTTP 429) after repeated bad guesses."""
    portal = WebCompanionPortal(save_dir=str(tmp_path), port=0, use_https=False)
    assert len(portal.token) >= 20
    assert len(portal.pin) == 6 and portal.pin.isdigit()

    await portal.start("127.0.0.1")
    try:
        # First (N - 1) invalid attempts return 403
        for i in range(PORTAL_MAX_FAILED_AUTH - 1):
            st, _, _ = await _raw_http_request(portal.bound_port, "GET", f"/?t=wrong-{i}")
            assert st == 403

        # Nth invalid attempt triggers 60s lockout (429)
        st, _, _ = await _raw_http_request(portal.bound_port, "GET", "/?t=wrong-final")
        assert st == 429

        # Even a valid token is blocked while lockout is active
        st, _, _ = await _raw_http_request(portal.bound_port, "GET", f"/?t={portal.token}")
        assert st == 429

        # A partial request header is drained briefly before the locked response and TCP close.
        reader, writer = await asyncio.open_connection("127.0.0.1", portal.bound_port)
        try:
            writer.write(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n")
            await writer.drain()
            raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2.0)
            assert raw_head.startswith(b"HTTP/1.1 429 ")
            body = await asyncio.wait_for(reader.read(), timeout=2.0)
            assert b"temporarily locked" in body
        finally:
            writer.close()
            await writer.wait_closed()
    finally:
        await portal.stop()


def test_portal_preferred_ip_uses_discovery_order(monkeypatch):
    monkeypatch.setattr(
        web_portal,
        "get_all_real_lan_ips",
        lambda include_loopback: ["192.168.1.15", "10.0.0.2"],
    )
    assert get_preferred_wifi_ip() == ("192.168.1.15", ["192.168.1.15", "10.0.0.2"])

    monkeypatch.setattr(web_portal, "get_all_real_lan_ips", lambda include_loopback: [])
    assert get_preferred_wifi_ip() == ("127.0.0.1", ["127.0.0.1"])


@pytest.mark.asyncio
async def test_portal_static_probes_do_not_trigger_auth_lockout(tmp_path):
    portal = WebCompanionPortal(save_dir=str(tmp_path), port=0, use_https=False)
    assert portal.bridge_enabled is False
    await portal.start("127.0.0.1")
    try:
        for path in web_portal._STATIC_PROBE_PATHS:
            status, _, _ = await _raw_http_request(portal.bound_port, "GET", path)
            assert status == 404
        assert portal._failed_auth_count == 0

        status, _, _ = await _raw_http_request(
            portal.bound_port, "GET", f"/?t={portal.token}"
        )
        assert status == 200
    finally:
        await portal.stop()


@pytest.mark.asyncio
async def test_portal_download_without_shared_file_returns_404(tmp_path):
    portal = WebCompanionPortal(save_dir=str(tmp_path), port=0, use_https=False)
    await portal.start("127.0.0.1")
    try:
        status, _, body = await _raw_http_request(
            portal.bound_port, "GET", f"/download?t={portal.token}"
        )
        assert status == 404
        assert b"No shared file configured for download." in body
    finally:
        await portal.stop()


@pytest.mark.asyncio
async def test_portal_index_escapes_hostname_and_fingerprint(tmp_path):
    portal = WebCompanionPortal(save_dir=str(tmp_path), port=0, use_https=False)
    portal.hostname = '<img src=x onerror="alert(1)">'
    portal.cert_fingerprint = "<script>alert(1)</script>"
    await portal.start("127.0.0.1")
    try:
        status, _, body = await _raw_http_request(
            portal.bound_port, "GET", f"/?t={portal.token}"
        )
        page = body.decode("utf-8")
        assert status == 200
        assert portal.hostname not in page
        assert portal.cert_fingerprint not in page
        assert "&lt;img" in page
        assert "&lt;script&gt;" in page
    finally:
        await portal.stop()


@pytest.mark.asyncio
async def test_concurrent_uploads_same_name_use_independent_parts(tmp_path, monkeypatch):
    portal = WebCompanionPortal(save_dir=str(tmp_path), port=0, use_https=False)
    await portal.start("127.0.0.1")
    monkeypatch.setattr(web_portal, "CHUNK_SIZE", 4096)
    payloads = [b"a" * (256 * 1024), b"b" * (256 * 1024)]
    try:
        results = await asyncio.gather(
            *(
                _raw_http_request(
                    portal.bound_port,
                    "POST",
                    f"/upload?t={portal.token}",
                    body=payload,
                    headers={"X-Filename": "same-name.bin"},
                )
                for payload in payloads
            )
        )
        assert all(status == 200 for status, _, _ in results)
        assert (tmp_path / "same-name.bin").read_bytes() in payloads
        assert list(tmp_path.glob(".upload_*.part")) == []
    finally:
        await portal.stop()


@pytest.mark.asyncio
async def test_portal_rfc5987_arabic_unicode_filename_download(tmp_path):
    """Non-Latin-1 (Arabic/Unicode) filenames must download cleanly via RFC 5987 UTF-8 headers."""
    arabic_file = tmp_path / "تقرير_المشروع_2026.txt"
    expected_bytes = "بيانات اختبار مشفرة بنجاح".encode("utf-8")
    arabic_file.write_bytes(expected_bytes)

    portal = WebCompanionPortal(
        save_dir=str(tmp_path),
        share_path=str(arabic_file),
        port=0,
        use_https=False,
    )
    await portal.start("127.0.0.1")
    try:
        st, hdrs, body = await _raw_http_request(
            portal.bound_port, "GET", f"/download?t={portal.token}&idx=0"
        )
        assert st == 200
        assert body == expected_bytes
        disp = hdrs.get("content-disposition", "")
        assert "filename*=UTF-8''" in disp
        assert urllib.parse.quote(arabic_file.name, safe="") in disp
    finally:
        await portal.stop()


@pytest.mark.asyncio
async def test_portal_peers_visibility_and_multi_pc_chat_bridge(tmp_path):
    """Phone portal exposes connected remote PCs via /peers and bridges messages to Session channels."""
    forwarded: list[tuple[str, str]] = []

    def _net_state():
        return {
            "connected_pcs": [
                {"channel": "Standalone Chat", "online": True, "status": "Connected via LAN"},
                {"channel": "Session #1", "online": True, "status": "Connected via IPv6 | 12 ms"},
            ]
        }

    portal = WebCompanionPortal(
        save_dir=str(tmp_path),
        port=0,
        use_https=False,
        on_chat_message=lambda ch, txt: forwarded.append((ch, txt)),
        get_network_state=_net_state,
        bridge_enabled=True,
    )
    await portal.start("127.0.0.1")
    try:
        # 1. Verify /peers returns Host PC + connected remote PCs
        st, _, body = await _raw_http_request(portal.bound_port, "GET", f"/peers?t={portal.token}")
        assert st == 200
        peers_data = json.loads(body.decode("utf-8"))
        assert peers_data["bridge_enabled"] is True
        ch_names = [c["channel"] for c in peers_data["connected_pcs"]]
        assert "Session #1" in ch_names

        # 2. Phone sends message to remote PC channel "Session #1"
        payload = json.dumps({"channel": "Session #1", "text": "Hello PC 1 from Phone"}).encode("utf-8")
        st, _, _ = await _raw_http_request(
            portal.bound_port,
            "POST",
            f"/chat?t={portal.token}&channel={urllib.parse.quote('Session #1')}",
            body=payload,
            headers={"Content-Type": "application/json"},
        )
        assert st == 200
        assert forwarded == [("Session #1", "Hello PC 1 from Phone")]

        # 3. Remote PC replies and Phone polls the channel
        portal.post_channel_message("Session #1", "Hi Phone, got your message!", sender="Remote PC (Session #1)")
        st, _, body = await _raw_http_request(
            portal.bound_port,
            "GET",
            f"/chat?t={portal.token}&channel={urllib.parse.quote('Session #1')}&since=0",
        )
        assert st == 200
        chat_data = json.loads(body.decode("utf-8"))
        texts = [m["text"] for m in chat_data["messages"]]
        assert "Hello PC 1 from Phone" in texts
        assert "Hi Phone, got your message!" in texts
    finally:
        await portal.stop()


@pytest.mark.asyncio
async def test_portal_static_browser_probes_do_not_trigger_lockout(tmp_path):
    """Safari/Chrome auto-requests must return 404 without burning auth attempts."""
    portal = WebCompanionPortal(save_dir=str(tmp_path), port=0, use_https=False)
    await portal.start("127.0.0.1")
    try:
        for probe in (
            "/favicon.ico",
            "/apple-touch-icon.png",
            "/apple-touch-icon-precomposed.png",
        ) * 3:
            status, _, _ = await _raw_http_request(portal.bound_port, "GET", probe)
            assert status == 404
        status, _, _ = await _raw_http_request(
            portal.bound_port, "GET", f"/?t={portal.token}"
        )
        assert status == 200
    finally:
        await portal.stop()


@pytest.mark.asyncio
async def test_portal_concurrent_identical_filename_uploads_no_collision(tmp_path):
    """Simultaneous uploads with the same filename must both succeed without part collisions."""
    portal = WebCompanionPortal(save_dir=str(tmp_path), port=0, use_https=False)
    await portal.start("127.0.0.1")
    try:
        body1 = b"photo-one-" * 20000
        body2 = b"photo-two-" * 20000
        r1, r2 = await asyncio.gather(
            _raw_http_request(
                portal.bound_port,
                "POST",
                f"/upload?t={portal.token}&name=image.jpg",
                body=body1,
            ),
            _raw_http_request(
                portal.bound_port,
                "POST",
                f"/upload?t={portal.token}&name=image.jpg",
                body=body2,
            ),
        )
        assert r1[0] == 200 and r2[0] == 200
        saved = sorted(p.name for p in tmp_path.iterdir() if p.is_file())
        assert saved == ["image.jpg", "image_1.jpg"]
        assert {
            (tmp_path / "image.jpg").read_bytes(),
            (tmp_path / "image_1.jpg").read_bytes(),
        } == {body1, body2}
    finally:
        await portal.stop()


def test_smart_wan_p5_relay_room_and_expired_signal_card():
    """P5: Relay room IDs use 128 bits, and expired signal cards are rejected."""
    import base64

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from P2Sfer.smart_wan import (
        decrypt_signal_card,
        derive_relay_room_id,
        derive_signaling_secrets,
    )

    code = "albar-cabit-dabox-elcad-facam"
    _, sig_key = derive_signaling_secrets(code)
    room = derive_relay_room_id(code, sig_key=sig_key)
    assert len(room) == 32 and all(c in "0123456789abcdef" for c in room)

    nonce = b"\x01" * 12
    stale_payload = json.dumps(
        {
            "r": "OFFER",
            "t": int(time.time()) - 600,
            "c": [["lan", "127.0.0.1", 9999]],
        }
    ).encode()
    stale_token = base64.urlsafe_b64encode(
        nonce + AESGCM(sig_key).encrypt(nonce, stale_payload, b"OFFER")
    ).decode()
    assert decrypt_signal_card(sig_key, "OFFER", stale_token) is None
@pytest.mark.asyncio
async def test_phase3_live_bidirectional_chat_during_active_transfer(tmp_path):
    """Receiver chat message must arrive at Sender WHILE chunks are still streaming (no deadlock/delay)."""
    from P2Sfer.config import CHUNK_SIZE
    from P2Sfer.protocol import handle_receiver_session, send_file_session

    src = tmp_path / "chat_while_sending.bin"
    payload = os.urandom(CHUNK_SIZE * 2 + 1024)
    src.write_bytes(payload)
    out_dir = tmp_path / "recv_chat"
    code = "albar-cabit-dabox-elcad-facam"

    sender_got_msg = asyncio.Event()
    rx_got_msg = asyncio.Event()
    sender_received: list[str] = []
    rx_received: list[str] = []
    done_ev = asyncio.Event()

    async def _send_from_rx(chat_sess):
        await asyncio.sleep(0.05)
        await chat_sess.send_chat("hello-from-receiver-mid-transfer")

    async def _send_from_tx(chat_sess):
        await chat_sess.send_chat("hello-from-sender-mid-transfer")

    srv = await asyncio.start_server(
        lambda r, w: handle_receiver_session(
            r,
            w,
            code,
            str(out_dir),
            auto_confirm_sas=True,
            done_event=done_ev,
            on_chat_message=lambda m: (rx_received.append(m), rx_got_msg.set()),
            on_chat_ready=lambda cs: asyncio.create_task(_send_from_rx(cs)),
        ),
        "127.0.0.1",
        0,
    )
    port = srv.sockets[0].getsockname()[1]

    async with srv:
        await send_file_session(
            "127.0.0.1",
            port,
            str(src),
            code,
            auto_confirm_sas=True,
            on_chat_message=lambda m: (sender_received.append(m), sender_got_msg.set()),
            on_chat_ready=lambda cs: asyncio.create_task(_send_from_tx(cs)),
        )
        await asyncio.wait_for(done_ev.wait(), timeout=10.0)

    assert "hello-from-sender-mid-transfer" in rx_received
    assert "hello-from-receiver-mid-transfer" in sender_received
    assert (out_dir / "chat_while_sending.bin").read_bytes() == payload


@pytest.mark.asyncio
async def test_phase3_folder_transfer_never_overwrites_existing_directory(tmp_path):
    """Fresh folder transfer must create `<name>_1` instead of clobbering an existing directory."""
    from P2Sfer.protocol import handle_receiver_session, send_file_session

    src_folder = tmp_path / "src" / "docs"
    src_folder.mkdir(parents=True)
    (src_folder / "note.txt").write_text("new-version", encoding="utf-8")

    out_dir = tmp_path / "downloads"
    existing = out_dir / "docs"
    existing.mkdir(parents=True)
    (existing / "note.txt").write_text("original-keep-me", encoding="utf-8")

    code = "albit-cabox-dacad-elcam-facap"
    done_ev = asyncio.Event()
    errors: list[Exception] = []

    srv = await asyncio.start_server(
        lambda r, w: handle_receiver_session(
            r,
            w,
            code,
            str(out_dir),
            auto_confirm_sas=True,
            done_event=done_ev,
            on_error=errors.append,
        ),
        "127.0.0.1",
        0,
    )
    port = srv.sockets[0].getsockname()[1]

    async with srv:
        await send_file_session("127.0.0.1", port, str(src_folder), code, auto_confirm_sas=True)
        await asyncio.wait_for(done_ev.wait(), timeout=10.0)

    assert not errors
    assert (existing / "note.txt").read_text(encoding="utf-8") == "original-keep-me"
    assert (out_dir / "docs_1" / "note.txt").read_text(encoding="utf-8") == "new-version"