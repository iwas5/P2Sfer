"""Unit tests verifying fixes for Claude's security and debug audit."""

import os
import json
import struct
import secrets
import asyncio
from unittest.mock import patch
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from P2Sfer.config import (
    PROTO_VERSION,
    CHUNK_SIZE,
    CHUNK_SEQ_OFFSET,
     SAFETY_DISK_BUFFER,
)
from P2Sfer.security import (
    sanitize_component,
    sanitize_manifest_relpath,
    validate_disk_and_bounds,
    create_pake_session,
    finalize_pake_session,
)
from P2Sfer.chunker import ChunkCryptoProcessor
from P2Sfer.protocol import (
    VirtualFolderStream,
    handle_receiver_session,
    _send_raw_handshake,
    _recv_raw_handshake,
    _send_encrypted_control,
    _put_or_check_writer,
)


# 1. Dotfile sanitization & sender collision handling (Bug #5)
def test_dotfile_sanitization_and_folder_collisions(tmp_path):
    assert sanitize_component(".env") == ".env"
    assert sanitize_component(".gitignore") == ".gitignore"
    assert sanitize_manifest_relpath("config/.env") == "config/.env"

    with pytest.raises(ValueError):
        sanitize_manifest_relpath("../.env")
    with pytest.raises(ValueError):
        sanitize_manifest_relpath("a/./b")

    # Both .env and env in the same directory must NOT collide!
    (tmp_path / ".env").write_bytes(b"SECRET=1")
    (tmp_path / "env").write_bytes(b"PUBLIC=2")
    # Also add two names that sanitize to the same string (e.g. a?b and a*b)
    stream = VirtualFolderStream.from_directory(str(tmp_path))
    paths = [m["path"] for m in stream.manifest]
    assert ".env" in paths
    assert "env" in paths
    assert len(paths) == 2


# 2. Exact chunk-length enforcement (Bug #7)
def test_exact_chunk_length_enforcement():
    key = secrets.token_bytes(32)
    salt = secrets.token_bytes(4)
    sid = secrets.token_bytes(16)
    proc = ChunkCryptoProcessor(key, salt, sid, proto_ver=2)

    short_data = b"short_chunk_payload"
    is_comp, enc = proc.encrypt_chunk(0 + CHUNK_SEQ_OFFSET, short_data, compress=False)

    # Matching expected_len succeeds
    dec = proc.decrypt_chunk(0 + CHUNK_SEQ_OFFSET, is_comp, enc, expected_len=len(short_data))
    assert dec == short_data

    # Non-final chunk expecting full CHUNK_SIZE rejects a short chunk
    with pytest.raises(ValueError, match="length mismatch"):
        proc.decrypt_chunk(0 + CHUNK_SEQ_OFFSET, is_comp, enc, expected_len=CHUNK_SIZE)

    # Final chunk expecting 10 bytes rejects a 19-byte chunk
    with pytest.raises(ValueError, match="length mismatch"):
        proc.decrypt_chunk(0 + CHUNK_SEQ_OFFSET, is_comp, enc, expected_len=10)


# 3. Disk check on resume accounts for already_received_bytes (Bug #6)
def test_disk_check_on_resume_subtracts_received_bytes(tmp_path):
    declared_size = 10 * 1024 * 1024 * 1024  # 10 GiB
    already_received = 9 * 1024 * 1024 * 1024  # 9 GiB already on disk
    fake_free = 2 * 1024 * 1024 * 1024  # Only 2 GiB free on disk

    class FakeUsage:
        free = fake_free

    with patch("shutil.disk_usage", return_value=FakeUsage()):
        # Fresh transfer of 10 GiB with 2 GiB free must fail
        with pytest.raises(MemoryError):
            validate_disk_and_bounds(str(tmp_path), declared_size, already_received_bytes=0)

        # Resumed transfer needing only 1 GiB + 500 MiB buffer with 2 GiB free must succeed
        chunks = validate_disk_and_bounds(
            str(tmp_path), declared_size, already_received_bytes=already_received
        )
        assert chunks == (declared_size + CHUNK_SIZE - 1) // CHUNK_SIZE


# 4. Writer-failure path does not hang when queue fills (Bug #1)
@pytest.mark.asyncio
async def test_writer_failure_does_not_hang():
    write_queue: asyncio.Queue = asyncio.Queue(maxsize=2)

    async def _failing_writer():
        item = await write_queue.get()
        raise OSError(f"Simulated disk full while writing {item[0]}")

    writer_task = asyncio.create_task(_failing_writer())

    with pytest.raises(OSError, match="Simulated disk full"):
        for i in range(10):
            await asyncio.wait_for(
                _put_or_check_writer(write_queue, writer_task, ("CHUNK", i, b"x", b"d" * 32)),
                timeout=1.0,
            )


# 5. Missing Ed25519 identity in handshake is rejected (Bug #3)
@pytest.mark.asyncio
async def test_missing_identity_handshake_rejected(tmp_path):
    code = "alpha-bravo-charlie-delta-echo"
    done_ev = asyncio.Event()

    async def _server_cb(r, w):
        await handle_receiver_session(
            r, w, pairing_code=code, save_dir=str(tmp_path), auto_confirm_sas=True, done_event=done_ev
        )

    server = await asyncio.start_server(_server_cb, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    async with server:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            session_id = secrets.token_bytes(16)
            spake, msg_out = create_pake_session(code)
            await _send_raw_handshake(writer, bytes([PROTO_VERSION]) + session_id + msg_out)
            peer_msg = await _recv_raw_handshake(reader)
            keys = finalize_pake_session(spake, peer_msg, session_id, PROTO_VERSION)

            s2r_gcm = AESGCM(keys["s2r_key"])
            r2s_gcm = AESGCM(keys["r2s_key"])

            # Send SENDER_OK WITHOUT pub_key / sig
            await _send_encrypted_control(
                writer,
                s2r_gcm,
                keys["s2r_salt"],
                session_id,
                1,
                {"verify": "SENDER_OK", "proto_ver": PROTO_VERSION},
            )

            # Receiver must reject the connection before sending RECEIVER_OK
            with pytest.raises((asyncio.IncompleteReadError, ConnectionError, ValueError)):
                await _recv_raw_handshake(reader)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
        assert not done_ev.is_set()