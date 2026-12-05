"""Automated Zero-Trust security, fuzzing, and resume test suite for p2p_lan."""

import os
import struct
import secrets
import asyncio
import pytest
import zstandard as zstd
from cryptography.exceptions import InvalidTag

from p2p_lan.config import (
    CHUNK_SIZE,
    MAX_HANDSHAKE_SIZE,
    PKT_CHUNK,
    CHUNK_SEQ_OFFSET,
)
from p2p_lan.security import (
    strict_sanitize_filename,
    sanitize_manifest_relpath,
    validate_disk_and_bounds,
    build_deterministic_nonce,
    build_aad,
    RateLimiter,
    TOFUManager,
)
from p2p_lan.chunker import ChunkCryptoProcessor, ResumeTracker
from p2p_lan.protocol import (
    VirtualFolderStream,
    send_file_session,
    handle_receiver_session,
)


def test_single_and_manifest_path_sanitization(tmp_path):
    """Test traversal, dotfiles, Windows reserved names, trailing dots, and NTFS streams."""
    save_dir = str(tmp_path)
    assert strict_sanitize_filename("../../parent_folder/config.ini", save_dir) == "config.ini"
    assert strict_sanitize_filename("..\\..\\other_folder\\app.bin", save_dir) == "app.bin"
    assert strict_sanitize_filename(".hidden_profile", save_dir) == ".hidden_profile"
    assert strict_sanitize_filename("CON.txt", save_dir) == "safe_CON.txt"
    assert strict_sanitize_filename("LPT1", save_dir) == "safe_LPT1"
    assert strict_sanitize_filename("report.txt:secret_stream", save_dir) == "report.txt_secret_stream"
    assert strict_sanitize_filename("trailing.dots...", save_dir) == "trailing.dots"

    for bad_path in ("../outside/file.txt", "sub/../../outside/data.bin", "/abs/path", "D:\\folder\\file.ini"):
        with pytest.raises(ValueError):
            sanitize_manifest_relpath(bad_path)

    cleaned_rel = sanitize_manifest_relpath(".hidden_dir/CON.txt/file:stream.bin.")
    assert cleaned_rel == ".hidden_dir/safe_CON.txt/file_stream.bin"


def test_lazy_folder_manifest_and_bounds(tmp_path):
    """Verify VirtualFolderStream does NOT create files during manifest validation (inode DoS fix)."""
    target_root = tmp_path / "lazy_recv"
    manifest = [
        {"path": "sub1/file1.bin", "size": 128},
        {"path": "sub2/empty.txt", "size": 0},
    ]
    vfs = VirtualFolderStream(str(target_root), manifest=manifest, mode="w")
    assert vfs.total_size == 128
    assert not target_root.exists()

    vfs.write_chunk(0, b"X" * 128)
    assert (target_root / "sub1" / "file1.bin").exists()
    assert not (target_root / "sub2" / "empty.txt").exists()

    vfs.finalize_empty_files()
    assert (target_root / "sub2" / "empty.txt").exists()


def test_bitflip_aad_swap_and_zip_bomb():
    """Verify AES-GCM InvalidTag on bit-flip/chunk_id swap and Zip Bomb max_output_size cap."""
    key = b"\x42" * 32
    salt = b"\x99" * 4
    sid = b"\xaa" * 16
    proc = ChunkCryptoProcessor(key, salt, sid)

    is_comp, enc = proc.encrypt_chunk(CHUNK_SEQ_OFFSET + 0, b"HelloWorld" * 500, compress=True)

    flipped = bytearray(enc)
    flipped[len(flipped) // 2] ^= 0x01
    with pytest.raises(InvalidTag):
        proc.decrypt_chunk(CHUNK_SEQ_OFFSET + 0, is_comp, bytes(flipped))

    with pytest.raises(InvalidTag):
        proc.decrypt_chunk(CHUNK_SEQ_OFFSET + 1, is_comp, enc)

    oversized_plain = b"\x00" * (CHUNK_SIZE + 4096)
    compressed_bomb = zstd.ZstdCompressor(level=3).compress(oversized_plain)
    nonce = build_deterministic_nonce(salt, CHUNK_SEQ_OFFSET + 5)
    aad = build_aad(sid, PKT_CHUNK, CHUNK_SEQ_OFFSET + 5, True)
    enc_bomb = proc.aesgcm.encrypt(nonce, compressed_bomb, aad)
    with pytest.raises((ValueError, zstd.ZstdError)):
        proc.decrypt_chunk(CHUNK_SEQ_OFFSET + 5, True, enc_bomb)


def test_tofu_trust_and_revocation(tmp_path):
    """Test Ed25519 TOFU identity creation, verification, conflict detection, and revocation."""
    tofu = TOFUManager(config_dir=tmp_path / "tofu")
    pub_hex = tofu.get_public_bytes().hex()
    sig_hex = tofu.sign(b"handshake-data").hex()
    assert tofu.verify_signature(pub_hex, sig_hex, b"handshake-data")

    state, pid = tofu.check_peer_trust(pub_hex)
    assert state == "UNKNOWN"
    tofu.save_trusted_peer(pid, pub_hex)
    assert tofu.check_peer_trust(pub_hex) == ("TRUSTED", pid)

    assert tofu.revoke_trusted_peer(pid) is True
    assert tofu.check_peer_trust(pub_hex) == ("UNKNOWN", pid)


def test_custom_tofu_directory_does_not_populate_default_key_cache(tmp_path, monkeypatch):
    monkeypatch.setattr(TOFUManager, "_cached_private_key", None)

    TOFUManager(config_dir=tmp_path / "custom-tofu")

    assert TOFUManager._cached_private_key is None


@pytest.mark.asyncio
async def test_frame_parser_fuzzing_and_survival(tmp_path):
    """
    Send 4 malformed/random/oversized TCP payloads to the receiver (below the 5-strike
    IP rate-limit threshold) and verify it survives and completes a valid file transfer.
    """
    src_file = tmp_path / "clean.bin"
    payload = os.urandom(256 * 1024)
    src_file.write_bytes(payload)
    out_dir = tmp_path / "downloads"
    code = "7391-tiger-falcon-oak"
    done_ev = asyncio.Event()
    local_limiter = RateLimiter()

    server = await asyncio.start_server(
        lambda r, w: handle_receiver_session(
            r, w, code, str(out_dir), True, done_ev, rate_limiter=local_limiter
        ),
        host="127.0.0.1",
        port=0,
    )
    port = server.sockets[0].getsockname()[1]

    async with server:
        fuzz_frames = [
            b"\x00\x00\x00\x00",
            struct.pack("!I", MAX_HANDSHAKE_SIZE + 50000),
            struct.pack("!I", 10) + b"short",
            struct.pack("!I", 32) + secrets.token_bytes(32),
        ]
        for frame in fuzz_frames:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(frame)
            await w.drain()
            w.close()
            await w.wait_closed()
            await asyncio.sleep(0.05)

        assert not done_ev.is_set()
        await send_file_session("127.0.0.1", port, str(src_file), code, True)
        await asyncio.wait_for(done_ev.wait(), timeout=5.0)

    saved = out_dir / "clean.bin"
    assert saved.exists()
    assert saved.read_bytes() == payload


@pytest.mark.asyncio
async def test_mid_transfer_drop_and_zero_loss_resume(tmp_path, monkeypatch):
    """Simulate a drop after 2 chunks on a 4-chunk file, verify state is persisted, and resume."""
    src_file = tmp_path / "resumable.bin"
    payload = os.urandom(CHUNK_SIZE * 3 + 65536)  # 4 chunks
    src_file.write_bytes(payload)
    out_dir = tmp_path / "recv_resume"
    code = "9912-dragon-storm-cobalt"
    done_ev = asyncio.Event()
    local_limiter = RateLimiter()

    server = await asyncio.start_server(
        lambda r, w: handle_receiver_session(
            r, w, code, str(out_dir), True, done_ev, rate_limiter=local_limiter
        ),
        host="127.0.0.1",
        port=0,
    )
    port = server.sockets[0].getsockname()[1]

    orig_encrypt = ChunkCryptoProcessor.encrypt_chunk
    call_count = 0

    def crashing_encrypt(self, chunk_id, raw_data, compress):
        nonlocal call_count
        if call_count >= 2:
            raise ConnectionResetError("Simulated mid-transfer connection drop")
        call_count += 1
        return orig_encrypt(self, chunk_id, raw_data, compress)

    async with server:
        monkeypatch.setattr(ChunkCryptoProcessor, "encrypt_chunk", crashing_encrypt)
        with pytest.raises(ConnectionResetError):
            await send_file_session("127.0.0.1", port, str(src_file), code, True)

        await asyncio.sleep(0.3)
        assert not done_ev.is_set()
        meta_file = out_dir / "resumable.bin.part.meta"
        assert meta_file.exists()

        monkeypatch.setattr(ChunkCryptoProcessor, "encrypt_chunk", orig_encrypt)
        await send_file_session("127.0.0.1", port, str(src_file), code, True)
        await asyncio.wait_for(done_ev.wait(), timeout=5.0)

    final_file = out_dir / "resumable.bin"
    assert final_file.exists()
    assert final_file.read_bytes() == payload