"""Active MitM signature-relay test verifying SPAKE2-bound TOFU channel binding (Protocol v2)."""

import os
import asyncio
import pytest
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from p2p_lan.security import (
    create_pake_session,
    finalize_pake_session,
    RateLimiter,
    TOFUManager,
)
from p2p_lan.protocol import (
    send_file_session,
    handle_receiver_session,
    _send_raw_handshake,
    _recv_raw_handshake,
    _send_encrypted_control,
    _recv_encrypted_control,
)


@pytest.mark.asyncio
async def test_active_mitm_signature_relay_defeated(tmp_path, monkeypatch):
    """
    Simulate an active MitM that knows the pairing code, pre-seeds mutual TOFU trust
    between Sender and Receiver, runs separate SPAKE2 sessions on both legs using the
    same version byte and session_id, and relays the genuine Ed25519 signatures across legs.
    With channel binding (tofu_binding), both sides must detect the MitM and abort.
    """
    monkeypatch.setattr(Path, "home", lambda: tmp_path)

    # Pre-seed mutual TOFU trust so both peers are 'TRUSTED' (would skip SAS prompt)
    tm = TOFUManager(config_dir=tmp_path / ".p2p_lan")
    pub_hex = tm.get_public_bytes().hex()
    peer_id = tm.peer_id_from_pub(pub_hex)
    tm.save_trusted_peer(peer_id, pub_hex)

    src_file = tmp_path / "secret.bin"
    src_file.write_bytes(os.urandom(65536))
    out_dir = tmp_path / "recv_mitm"
    code = "7777-tiger-falcon-oak"
    done_ev = asyncio.Event()
    local_limiter = RateLimiter()

    recv_server = await asyncio.start_server(
        lambda r, w: handle_receiver_session(
            r,
            w,
            code,
            str(out_dir),
            auto_confirm_sas=False,
            done_event=done_ev,
            rate_limiter=local_limiter,
        ),
        host="127.0.0.1",
        port=0,
    )
    recv_port = recv_server.sockets[0].getsockname()[1]

    async def _mitm_proxy(s_reader: asyncio.StreamReader, s_writer: asyncio.StreamWriter):
        r_reader, r_writer = await asyncio.open_connection("127.0.0.1", recv_port)
        try:
            # Leg 1 (Sender <-> MitM): intercept version (1B) + session_id (16B) + sender SPAKE2 msg
            raw_hello = await _recv_raw_handshake(s_reader)
            proto_ver = raw_hello[0]
            session_id = raw_hello[1:17]
            s_spake_msg = raw_hello[17:]

            mitm_s_spake, mitm_to_s_msg = create_pake_session(code)
            await _send_raw_handshake(s_writer, mitm_to_s_msg)
            keys_s = finalize_pake_session(
                mitm_s_spake, s_spake_msg, session_id, proto_ver=proto_ver
            )

            # Leg 2 (MitM <-> Receiver): reuse exact same version + session_id with MitM's SPAKE2
            mitm_r_spake, mitm_to_r_msg = create_pake_session(code)
            await _send_raw_handshake(
                r_writer, bytes([proto_ver]) + session_id + mitm_to_r_msg
            )
            r_raw = await _recv_raw_handshake(r_reader)
            r_spake_msg = r_raw
            keys_r = finalize_pake_session(
                mitm_r_spake, r_spake_msg, session_id, proto_ver=proto_ver
            )

            # Decrypt Sender's SENDER_OK on Leg 1 and re-encrypt/relay onto Leg 2
            sender_confirm = await _recv_encrypted_control(
                s_reader, AESGCM(keys_s["s2r_key"]), keys_s["s2r_salt"], session_id, 1
            )
            await _send_encrypted_control(
                r_writer,
                AESGCM(keys_r["s2r_key"]),
                keys_r["s2r_salt"],
                session_id,
                1,
                sender_confirm,
            )

            # Receiver rejects the relayed signature because tofu_binding differs and closes Leg 2
            r_confirm = await _recv_encrypted_control(
                r_reader, AESGCM(keys_r["r2s_key"]), keys_r["r2s_salt"], session_id, 1
            )
            await _send_encrypted_control(
                s_writer,
                AESGCM(keys_s["r2s_key"]),
                keys_s["r2s_salt"],
                session_id,
                1,
                r_confirm,
            )
        except Exception:
            pass
        finally:
            s_writer.close()
            r_writer.close()

    mitm_server = await asyncio.start_server(_mitm_proxy, host="127.0.0.1", port=0)
    mitm_port = mitm_server.sockets[0].getsockname()[1]

    async with recv_server, mitm_server:
        with pytest.raises(PermissionError):
            await send_file_session(
                "127.0.0.1",
                mitm_port,
                str(src_file),
                code,
                auto_confirm_sas=False,
            )
        assert not done_ev.is_set()