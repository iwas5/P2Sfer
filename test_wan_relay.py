"""Step 5B: blind TCP/TLS relay + WAN client (loopback). Plain sync tests driving asyncio.run()."""

import os
import ssl
import asyncio
import hashlib
import datetime
from types import SimpleNamespace

import pytest

from p2p_lan import protocol, relay, cli
from p2p_lan.relay import (
    RelayConfig,
    RelayServer,
    RelayError,
    RelayAuthError,
    RelayPinError,
    RelayTimeout,
    open_relay_stream,
    serve_via_relay,
    send_via_relay,
    start_relay,
    new_room_id,
)
from p2p_lan.security import TOFUManager, RateLimiter, generate_pairing_code
from p2p_lan.config import CHUNK_SIZE, CHUNK_SEQ_OFFSET

NAME = "data.bin"


@pytest.fixture(autouse=True)
def _isolated_identity(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.delenv("P2P_LAN_KEY_PASSPHRASE", raising=False)
    monkeypatch.delenv("P2P_LAN_CODE", raising=False)
    monkeypatch.delenv("P2P_RELAY_TOKEN", raising=False)
    monkeypatch.setattr(TOFUManager, "_cached_private_key", None)


def _plain_cfg(port, token=None):
    return RelayConfig("127.0.0.1", port, token=token, tls=False)


def _make_cert(tmp_path):
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "p2p-relay")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    return str(cert_path), str(key_path), hashlib.sha256(der).hexdigest()


async def _start(server=None, cert=None, key=None):
    aio, srv = await start_relay("127.0.0.1", 0, cert, key, server=server or RelayServer())
    return aio, srv, aio.sockets[0].getsockname()[1]


async def _stop(aio):
    aio.close()
    await aio.wait_closed()


# --------------------------------------------------------------------------- pure helpers

def test_ticket_split_and_format():
    room = new_room_id()
    assert len(room) == 32
    assert relay.split_ticket(relay.make_ticket(room, "alpha-bravo-charlie")) == (room, "alpha-bravo-charlie")
    # a custom code that merely contains ':' must not be mistaken for a ticket
    assert relay.split_ticket("not-a-room:secret-code-1234") == (None, "not-a-room:secret-code-1234")
    assert relay.split_ticket("plain-code-words-here") == (None, "plain-code-words-here")


def test_parse_address_and_fingerprint():
    assert relay.parse_relay_address("relay.example.com") == ("relay.example.com", 9443)
    assert relay.parse_relay_address("10.0.0.5:7000") == ("10.0.0.5", 7000)
    assert relay.parse_relay_address("[::1]:7000") == ("::1", 7000)
    fp = "AB:" * 31 + "AB"
    assert relay.normalize_fingerprint(fp) == "ab" * 32
    raised = False
    try:
        relay.normalize_fingerprint("abcd")
    except ValueError:
        raised = True
    assert raised


def test_cli_ticket_keeps_room_out_of_code_validation(monkeypatch):
    room = new_room_id()
    args = SimpleNamespace(code=f"{room}:alpha-bravo-charlie-delta", code_stdin=False)
    assert cli._resolve_pairing_code(args, is_receiver=True) == "alpha-bravo-charlie-delta"
    assert args.relay_room == room

    # A weak code must still be rejected even though the 33-char prefix would pad its length.
    weak = SimpleNamespace(code=f"{room}:aaa", code_stdin=False)
    raised = False
    try:
        cli._resolve_pairing_code(weak, is_receiver=True)
    except ValueError:
        raised = True
    assert raised


# --------------------------------------------------------------------------- relay behaviour

def test_pairs_and_pipes_bytes_both_ways(tmp_path):
    async def scenario():
        aio, srv, port = await _start()
        cfg, room = _plain_cfg(port), new_room_id()
        try:
            listen = asyncio.ensure_future(open_relay_stream(cfg, room, "listen", pair_timeout=10))
            await asyncio.sleep(0.1)
            dr, dw, dmsg = await open_relay_stream(cfg, room, "dial", pair_timeout=10)
            lr, lw, lmsg = await listen
            assert dmsg["status"] == lmsg["status"] == "PAIRED"
            assert dmsg["self_addr"][0] == "127.0.0.1"          # own address only (STUN-like)
            payload = os.urandom(3 * 1024 * 1024)               # > several copy buffers: ordering/backpressure
            dw.write(payload)
            await dw.drain()
            assert await asyncio.wait_for(lr.readexactly(len(payload)), 10) == payload
            lw.write(b"ack-from-receiver")
            await lw.drain()
            assert await asyncio.wait_for(dr.readexactly(17), 10) == b"ack-from-receiver"
            for w in (dw, lw):
                w.close()
        finally:
            await _stop(aio)

    asyncio.run(scenario())


def test_dial_first_waits_for_listener(tmp_path):
    async def scenario():
        aio, srv, port = await _start()
        cfg, room = _plain_cfg(port), new_room_id()
        try:
            dial = asyncio.ensure_future(open_relay_stream(cfg, room, "dial", pair_timeout=10))
            await asyncio.sleep(0.2)
            assert not dial.done()
            lr, lw, _ = await open_relay_stream(cfg, room, "listen", pair_timeout=10)
            dr, dw, _ = await dial
            dw.write(b"hello")
            await dw.drain()
            assert await asyncio.wait_for(lr.readexactly(5), 5) == b"hello"
            dw.close()
            lw.close()
        finally:
            await _stop(aio)

    asyncio.run(scenario())


def test_relay_never_sees_plaintext_or_code(tmp_path, monkeypatch):
    marker = b"TOP-SECRET-MARKER-" * 64
    code = generate_pairing_code()
    seen = bytearray()

    class Tap(RelayServer):
        async def _pump(self, src, dst, state, direction):
            orig_write = dst.write

            def spy(data):
                seen.extend(data)
                return orig_write(data)

            dst.write = spy
            await super()._pump(src, dst, state, direction)

    save_dir = tmp_path / "recv"
    save_dir.mkdir()
    src = tmp_path / NAME
    src.write_bytes(marker * 200)

    async def scenario():
        aio, srv, port = await _start(Tap())
        try:
            await _e2e(_plain_cfg(port), src, save_dir, code=code)
        finally:
            await _stop(aio)

    asyncio.run(scenario())
    assert (save_dir / NAME).read_bytes() == marker * 200
    assert len(seen) > 0
    assert b"TOP-SECRET-MARKER" not in bytes(seen)
    assert code.encode() not in bytes(seen)


def test_token_challenge_response(tmp_path):
    async def scenario():
        aio, srv, port = await _start(RelayServer(token="s3cret"))
        room = new_room_id()
        try:
            for bad in (None, "wrong"):
                raised = None
                try:
                    await open_relay_stream(_plain_cfg(port, bad), room, "dial", pair_timeout=5)
                except RelayAuthError as exc:
                    raised = exc
                assert raised is not None
            cfg = _plain_cfg(port, "s3cret")
            listen = asyncio.ensure_future(open_relay_stream(cfg, room, "listen", pair_timeout=10))
            await asyncio.sleep(0.1)
            _, dw, _ = await open_relay_stream(cfg, room, "dial", pair_timeout=10)
            _, lw, _ = await listen
            dw.close()
            lw.close()
        finally:
            await _stop(aio)

    asyncio.run(scenario())


def test_bad_room_id_rejected():
    async def scenario():
        aio, srv, port = await _start()
        try:
            raised = False
            try:
                await open_relay_stream(_plain_cfg(port), "not-a-valid-room", "dial")
            except ValueError:  # rejected client-side before touching the network
                raised = True
            assert raised
            # a hostile client skipping that check is rejected by the relay itself
            r, w = await asyncio.open_connection("127.0.0.1", port)
            await relay._read_frame(r, 5)
            w.write(relay._frame({"v": 1, "op": "dial", "room": "../../etc", "mac": ""}))
            await w.drain()
            msg = await relay._read_frame(r, 5)
            assert msg == {"status": "ERROR", "reason": "BAD_HELLO"}
            w.close()
        finally:
            await _stop(aio)

    asyncio.run(scenario())


def test_pre_pairing_timeout():
    async def scenario():
        aio, srv, port = await _start(RelayServer(pre_pair_timeout=0.4))
        try:
            raised = None
            try:
                await open_relay_stream(_plain_cfg(port), new_room_id(), "dial", pair_timeout=5)
            except RelayTimeout as exc:
                raised = exc
            assert raised is not None
            assert srv._rooms == {}
        finally:
            await _stop(aio)

    asyncio.run(scenario())


def test_waiter_that_hangs_up_frees_the_room():
    async def scenario():
        aio, srv, port = await _start()
        room = new_room_id()
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            await relay._read_frame(r, 5)
            w.write(relay._frame({"v": 1, "op": "listen", "room": room, "mac": ""}))
            await w.drain()
            assert (await relay._read_frame(r, 5))["status"] == "WAITING"
            assert room in srv._rooms
            w.close()
            for _ in range(50):
                if room not in srv._rooms:
                    break
                await asyncio.sleep(0.05)
            assert room not in srv._rooms
        finally:
            await _stop(aio)

    asyncio.run(scenario())


def test_same_role_replaces_stale_waiter():
    async def scenario():
        aio, srv, port = await _start()
        cfg, room = _plain_cfg(port), new_room_id()
        try:
            old = asyncio.ensure_future(open_relay_stream(cfg, room, "listen", pair_timeout=5))
            await asyncio.sleep(0.2)
            new = asyncio.ensure_future(open_relay_stream(cfg, room, "listen", pair_timeout=10))
            await asyncio.sleep(0.2)
            raised = None
            try:
                await old
            except RelayError as exc:
                raised = exc
            assert raised is not None   # REPLACED
            _, dw, _ = await open_relay_stream(cfg, room, "dial", pair_timeout=10)
            _, lw, _ = await new
            dw.close()
            lw.close()
        finally:
            await _stop(aio)

    asyncio.run(scenario())


def test_idle_session_is_closed():
    async def scenario():
        aio, srv, port = await _start(RelayServer(idle_timeout=0.6))
        cfg, room = _plain_cfg(port), new_room_id()
        try:
            listen = asyncio.ensure_future(open_relay_stream(cfg, room, "listen", pair_timeout=10))
            await asyncio.sleep(0.1)
            dr, dw, _ = await open_relay_stream(cfg, room, "dial", pair_timeout=10)
            lr, lw, _ = await listen
            assert await asyncio.wait_for(dr.read(1), 5) == b""     # relay closed the idle session
            dw.close()
            lw.close()
        finally:
            await _stop(aio)

    asyncio.run(scenario())


def test_one_way_traffic_is_not_idle():
    async def scenario():
        aio, srv, port = await _start(RelayServer(idle_timeout=0.8))
        cfg, room = _plain_cfg(port), new_room_id()
        try:
            listen = asyncio.ensure_future(open_relay_stream(cfg, room, "listen", pair_timeout=10))
            await asyncio.sleep(0.1)
            dr, dw, _ = await open_relay_stream(cfg, room, "dial", pair_timeout=10)
            lr, lw, _ = await listen
            for _ in range(6):          # ~1.5 s of sender->receiver only; receiver->sender stays silent
                dw.write(b"x" * 1024)
                await dw.drain()
                assert await asyncio.wait_for(lr.readexactly(1024), 5) == b"x" * 1024
                await asyncio.sleep(0.25)
            dw.close()
            lw.close()
        finally:
            await _stop(aio)

    asyncio.run(scenario())


def test_session_byte_cap():
    async def scenario():
        aio, srv, port = await _start(RelayServer(max_session_bytes=200_000))
        cfg, room = _plain_cfg(port), new_room_id()
        try:
            listen = asyncio.ensure_future(open_relay_stream(cfg, room, "listen", pair_timeout=10))
            await asyncio.sleep(0.1)
            dr, dw, _ = await open_relay_stream(cfg, room, "dial", pair_timeout=10)
            lr, lw, _ = await listen
            dw.write(b"y" * 500_000)
            await dw.drain()
            got = 0
            while True:
                chunk = await asyncio.wait_for(lr.read(65536), 5)
                if not chunk:
                    break
                got += len(chunk)
            assert got <= 200_000 + 65536
            dw.close()
        finally:
            await _stop(aio)

    asyncio.run(scenario())


def test_per_ip_connection_cap():
    async def scenario():
        aio, srv, port = await _start(RelayServer(max_conns_per_ip=2))
        try:
            held = []
            for _ in range(2):
                r, w = await asyncio.open_connection("127.0.0.1", port)
                await relay._read_frame(r, 5)
                held.append((r, w))
            r, w = await asyncio.open_connection("127.0.0.1", port)
            msg = await relay._read_frame(r, 5)
            assert msg == {"status": "ERROR", "reason": "BUSY"}
            for _, hw in held:
                hw.close()
            w.close()
        finally:
            await _stop(aio)

    asyncio.run(scenario())


def test_repeated_auth_failures_get_blocked():
    async def scenario():
        aio, srv, port = await _start(RelayServer(token="s3cret"))
        try:
            for _ in range(relay.AUTH_FAIL_LIMIT):
                try:
                    await open_relay_stream(_plain_cfg(port, "wrong"), new_room_id(), "dial", pair_timeout=5)
                except RelayAuthError:
                    pass
            r, w = await asyncio.open_connection("127.0.0.1", port)
            data = await asyncio.wait_for(r.read(10), 5)
            assert data == b""          # blocked IP: connection dropped before any hello
            w.close()
        finally:
            await _stop(aio)

    asyncio.run(scenario())


def test_relay_failure_records_prune_stale_addresses(monkeypatch):
    now = 1000.0
    monkeypatch.setattr(relay.time, "monotonic", lambda: now)
    server = RelayServer()
    server._fails["stale"] = [1, 0.0, now - relay.AUTH_BLOCK_SECONDS - 1]
    for i in range(1024):
        server._fails[f"recent-{i}"] = [1, 0.0, now]

    server._record_fail("new-address")

    assert "stale" not in server._fails
    assert "recent-0" in server._fails
    assert server._fails["new-address"] == [1, 0.0, now]


def test_relay_expired_block_entry_is_removed(monkeypatch):
    now = 1000.0
    monkeypatch.setattr(relay.time, "monotonic", lambda: now)
    server = RelayServer()
    server._fails["expired"] = [0, now - 1, now - relay.AUTH_BLOCK_SECONDS - 1]

    assert server._is_blocked("expired") is False
    assert "expired" not in server._fails


# --------------------------------------------------------------------------- TLS

def test_tls_pinned_fingerprint(tmp_path):
    cert, key, fp = _make_cert(tmp_path)

    async def scenario():
        aio, srv, port = await _start(cert=cert, key=key)
        room = new_room_id()
        try:
            good = RelayConfig("127.0.0.1", port, fingerprint=fp, tls=True)
            listen = asyncio.ensure_future(open_relay_stream(good, room, "listen", pair_timeout=10))
            await asyncio.sleep(0.2)
            _, dw, _ = await open_relay_stream(good, room, "dial", pair_timeout=10)
            _, lw, _ = await listen
            dw.close()
            lw.close()

            wrong = RelayConfig("127.0.0.1", port, fingerprint="00" * 32, tls=True)
            raised = None
            try:
                await open_relay_stream(wrong, new_room_id(), "dial", pair_timeout=5)
            except RelayPinError as exc:
                raised = exc
            assert raised is not None

            unpinned = RelayConfig("127.0.0.1", port, tls=True)    # self-signed, no pin -> must fail closed
            raised = None
            try:
                await open_relay_stream(unpinned, new_room_id(), "dial", pair_timeout=5)
            except RelayPinError as exc:
                raised = exc
            assert raised is not None
        finally:
            await _stop(aio)

    asyncio.run(scenario())


def test_server_cert_fingerprint_helper(tmp_path):
    cert, key, fp = _make_cert(tmp_path)
    assert relay._cert_fingerprint(cert) == fp


# --------------------------------------------------------------------------- end-to-end transfers

async def _e2e(cfg, src, save_dir, *, code=None, room=None, delta=False, retries=0,
               progress_callback=None, rx_delta=False, on_session=None):
    code = code or generate_pairing_code()
    room = room or new_room_id()
    stop = asyncio.Event()
    limiter = RateLimiter()   # per receiver, like the CLI (the module default is shared process-wide)

    async def handler(reader, writer):
        if on_session is not None:
            on_session()
        await protocol.handle_receiver_session(
            reader,
            writer,
            pairing_code=code,
            save_dir=str(save_dir),
            auto_confirm_sas=True,
            done_event=stop,
            rate_limiter=limiter,
            one_time_code=True,
            delta=rx_delta,
        )

    rx = asyncio.ensure_future(serve_via_relay(cfg, room, handler, stop, log=lambda *_: None))
    await asyncio.sleep(0.2)

    def send_over(stream):
        return protocol.send_file_session(
            "relay", 0, str(src), code, auto_confirm_sas=True, delta=delta,
            progress_callback=progress_callback, stream=stream,
        )

    try:
        await asyncio.wait_for(
            send_via_relay(cfg, room, send_over, retries=retries, log=lambda *_: None), timeout=120
        )
        await asyncio.wait_for(stop.wait(), 30)
    finally:
        stop.set()
        await asyncio.gather(rx, return_exceptions=True)


def test_transfer_through_tls_relay(tmp_path):
    cert, key, fp = _make_cert(tmp_path)
    save_dir = tmp_path / "recv"
    save_dir.mkdir()
    data = os.urandom(2 * CHUNK_SIZE + 4321)
    src = tmp_path / NAME
    src.write_bytes(data)

    async def scenario():
        aio, srv, port = await _start(RelayServer(token="tok"), cert, key)
        try:
            cfg = RelayConfig("127.0.0.1", port, token="tok", fingerprint=fp, tls=True)
            await _e2e(cfg, src, save_dir)
        finally:
            await _stop(aio)

    asyncio.run(scenario())
    assert (save_dir / NAME).read_bytes() == data
    assert sorted(os.listdir(save_dir)) == [NAME]


def test_delta_sync_over_relay(tmp_path, monkeypatch):
    old = os.urandom(3 * CHUNK_SIZE + 77)
    new = bytearray(old)
    new[CHUNK_SIZE : 2 * CHUNK_SIZE] = os.urandom(CHUNK_SIZE)
    save_dir = tmp_path / "recv"
    save_dir.mkdir()
    (save_dir / NAME).write_bytes(old)
    src = tmp_path / "send" / NAME
    src.parent.mkdir()
    src.write_bytes(bytes(new))

    sent = []
    orig = protocol.ChunkCryptoProcessor.encrypt_chunk

    def spy(self, chunk_seq_id, raw_data, compress=True):
        sent.append(chunk_seq_id - CHUNK_SEQ_OFFSET)
        return orig(self, chunk_seq_id, raw_data, compress)

    monkeypatch.setattr(protocol.ChunkCryptoProcessor, "encrypt_chunk", spy)

    async def scenario():
        aio, srv, port = await _start()
        try:
            await _e2e(_plain_cfg(port), src, save_dir, delta=True, rx_delta=True)
        finally:
            await _stop(aio)

    asyncio.run(scenario())
    assert (save_dir / NAME).read_bytes() == bytes(new)
    assert sorted(sent) == [1]


def test_dropped_connection_reconnects_and_resumes(tmp_path, monkeypatch):
    data = os.urandom(3 * CHUNK_SIZE + 999)       # 4 chunks
    save_dir = tmp_path / "recv"
    save_dir.mkdir()
    src = tmp_path / NAME
    src.write_bytes(data)

    received = {"attempt": 0, "ids": {1: [], 2: []}}
    orig_dec = protocol.ChunkCryptoProcessor.decrypt_chunk

    def spy_dec(self, chunk_seq_id, *a, **k):
        cid = chunk_seq_id - CHUNK_SEQ_OFFSET if chunk_seq_id >= CHUNK_SEQ_OFFSET else chunk_seq_id
        received["ids"][received["attempt"]].append(cid)
        return orig_dec(self, chunk_seq_id, *a, **k)

    monkeypatch.setattr(protocol.ChunkCryptoProcessor, "decrypt_chunk", spy_dec)
    monkeypatch.setattr(relay.asyncio, "sleep", _fast_sleep(relay.asyncio.sleep))

    calls = {"n": 0, "dropped": False}

    def flaky_progress(sent, total):
        calls["n"] += 1
        if not calls["dropped"] and calls["n"] == 2:   # 4G drop after two chunks reached the wire
            calls["dropped"] = True
            raise ConnectionResetError("simulated 4G drop")

    def next_session():   # receiver-side session counter: attempt 1 = first connection, 2 = reconnect
        received["attempt"] += 1

    async def scenario():
        aio, srv, port = await _start()
        try:
            await _e2e(_plain_cfg(port), src, save_dir, retries=2,
                       progress_callback=flaky_progress, on_session=next_session)
        finally:
            await _stop(aio)

    asyncio.run(scenario())
    assert (save_dir / NAME).read_bytes() == data
    assert received["attempt"] == 2
    first, second = set(received["ids"][1]), set(received["ids"][2])
    assert first, "receiver should have persisted chunks before the drop"
    assert first.isdisjoint(second), "resumed attempt must not resend chunks the receiver already has"
    assert first | second == {0, 1, 2, 3}


def _fast_sleep(real_sleep):
    async def fast(delay, *a, **k):
        return await real_sleep(min(delay, 0.05), *a, **k)
    return fast


def test_sender_does_not_retry_auth_errors(tmp_path, monkeypatch):
    attempts = {"n": 0}

    async def scenario():
        aio, srv, port = await _start(RelayServer(token="s3cret"))
        try:
            async def send(stream):
                attempts["n"] += 1

            raised = None
            try:
                await send_via_relay(_plain_cfg(port, "nope"), new_room_id(), send, retries=3, log=lambda *_: None)
            except RelayAuthError as exc:
                raised = exc
            assert raised is not None
        finally:
            await _stop(aio)

    asyncio.run(scenario())
    assert attempts["n"] == 0


def test_cli_direct_first_falls_back_to_relay(tmp_path, monkeypatch):
    data = os.urandom(CHUNK_SIZE + 5)
    save_dir = tmp_path / "recv"
    save_dir.mkdir()
    src = tmp_path / NAME
    src.write_bytes(data)
    code, room = generate_pairing_code(), new_room_id()
    monkeypatch.setenv("P2P_LAN_CODE", relay.make_ticket(room, code))

    async def scenario():
        aio, srv, port = await _start()
        stop = asyncio.Event()
        limiter = RateLimiter()

        async def handler(reader, writer):
            await protocol.handle_receiver_session(
                reader, writer, pairing_code=code, save_dir=str(save_dir),
                auto_confirm_sas=True, done_event=stop, rate_limiter=limiter, one_time_code=True,
            )

        rx = asyncio.ensure_future(serve_via_relay(_plain_cfg(port), room, handler, stop, log=lambda *_: None))
        await asyncio.sleep(0.2)
        args = SimpleNamespace(
            filepath=str(src), host="127.0.0.1", port=1,   # nothing listens on port 1 -> direct attempt fails fast
            code=None, code_stdin=False, yes=True, no_ignore_junk=False, delta=False,
            relay=f"127.0.0.1:{port}", relay_token=None, relay_fingerprint=None,
            relay_insecure=True, retries=0,
        )
        try:
            await asyncio.wait_for(cli._run_sender(args), 120)
            await asyncio.wait_for(stop.wait(), 30)
        finally:
            stop.set()
            await asyncio.gather(rx, return_exceptions=True)
            await _stop(aio)

    asyncio.run(scenario())
    assert (save_dir / NAME).read_bytes() == data