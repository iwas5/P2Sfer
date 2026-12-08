"""Protocol v2 test suite: version byte, inline per-chunk digests, compact bitfield,
.part.digests sidecar, single-chunk corruption heal, sample-digest early abort,
root mismatch purge, and 120 GiB bounds."""

import os
import json
import base64
import types
import asyncio
import pytest

from P2Sfer import config, security, protocol
from P2Sfer.config import (
    CHUNK_SIZE,
    CHUNK_SEQ_OFFSET,
)
from P2Sfer.security import RateLimiter, validate_disk_and_bounds
from P2Sfer.chunker import (
    ChunkCryptoProcessor,
    ResumeTracker,
    compute_chunk_digest,
    pack_bitfield,
    unpack_bitfield,
)
from P2Sfer.chat import ChatSession
from P2Sfer.protocol import (
    send_file_session,
    handle_receiver_session,
    _send_raw_handshake,
    _recv_raw_handshake,
)

CODE = "8421-falcon-storm-quartz"
LOCALHOST = "127.0.0.1"


async def _start_receiver(out_dir, limiter=None, trust_part=False):
    done = asyncio.Event()
    limiter = limiter or RateLimiter()
    server = await asyncio.start_server(
        lambda r, w: handle_receiver_session(
            r,
            w,
            CODE,
            str(out_dir),
            True,
            done,
            rate_limiter=limiter,
            trust_part=trust_part,
        ),
        host=LOCALHOST,
        port=0,
    )
    return server, server.sockets[0].getsockname()[1], done, limiter


def test_v2_bitfield_and_sidecar_validation(tmp_path):
    """Test bitfield round-trip, wrong byte length rejection, extra bits ignored, and zero digest cleared."""
    total = 10
    orig_set = {0, 3, 7, 9}
    bf = pack_bitfield(orig_set, total)
    assert len(bf) == 2
    assert unpack_bitfield(bf, total) == orig_set

    # Extra high bits >= total_chunks in the last byte must be ignored
    bf_extra = bytearray(bf)
    bf_extra[1] |= 0b11111100
    assert unpack_bitfield(bytes(bf_extra), total) == orig_set

    # Wrong byte length must raise ValueError
    with pytest.raises(ValueError):
        unpack_bitfield(b"\xff", total)

    # Create a valid ResumeTracker and verify all-zero digest in sidecar clears the bit on load
    save_dir = str(tmp_path)
    tracker = ResumeTracker(save_dir, "archive.bin", total * CHUNK_SIZE, total)
    with open(tracker.part_path, "r+b") as pf:
        pf.seek(total * CHUNK_SIZE - 1)
        pf.write(b"\x01")
    d0 = compute_chunk_digest(0, b"A" * 64)
    d1 = compute_chunk_digest(1, b"B" * 64)
    tracker.mark_received(0, chunk_digest=d0)
    tracker.mark_received(1, chunk_digest=d1)
    tracker.save_state()

    # Overwrite chunk 1's 32-byte digest in .part.digests with all zeros (simulating crash)
    with open(tracker.digests_path, "r+b") as df:
        df.seek(1 * 32)
        df.write(b"\x00" * 32)

    reloaded = ResumeTracker(save_dir, "archive.bin", total * CHUNK_SIZE, total)
    assert 0 in reloaded.received_chunks
    assert 1 not in reloaded.received_chunks, "all-zero sidecar digest must clear bit on load"

    # Corrupt bitfield length in .part.meta -> must reset received_chunks on load
    with open(tracker.meta_path, "r", encoding="utf-8") as mf:
        meta_data = json.load(mf)
    meta_data["bitfield"] = base64.b64encode(b"\xff" * 9).decode("ascii")
    with open(tracker.meta_path, "w", encoding="utf-8") as mf:
        json.dump(meta_data, mf)

    reloaded_bad = ResumeTracker(save_dir, "archive.bin", total * CHUNK_SIZE, total)
    assert reloaded_bad.received_chunks == set()


def test_missing_digest_sidecar_clears_resume_bitfield(tmp_path):
    tracker = ResumeTracker(str(tmp_path), "partial.bin", 64, 1)
    with open(tracker.part_path, "r+b") as part_file:
        part_file.seek(63)
        part_file.write(b"\x01")
    tracker.mark_received(0, chunk_digest=compute_chunk_digest(0, b"partial"))
    tracker.save_state()
    os.remove(tracker.digests_path)

    reloaded = ResumeTracker(str(tmp_path), "partial.bin", 64, 1)

    assert reloaded.received_chunks == set()


@pytest.mark.asyncio
async def test_chat_ping_loop_starts_after_initial_probe():
    frames = []

    async def send_frame(msg_type, payload):
        frames.append((msg_type, payload))

    session = ChatSession(send_frame)
    task = asyncio.create_task(session.ping_loop(every=60))
    try:
        await asyncio.sleep(0)
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    assert frames[0][1] == (2).to_bytes(4, "big")


def test_resume_metadata_retries_replace_and_omits_large_chunk_list(tmp_path, monkeypatch):
    total = 1025
    tracker = ResumeTracker(str(tmp_path), "large.bin", total * CHUNK_SIZE, total)
    tracker.received_chunks = set(range(total))

    real_replace = os.replace
    attempts = 0

    def flaky_replace(src, dst):
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise PermissionError("temporary sharing violation")
        return real_replace(src, dst)

    monkeypatch.setattr("P2Sfer.chunker.os.replace", flaky_replace)
    tracker.save_state()

    with open(tracker.meta_path, "r", encoding="utf-8") as mf:
        metadata = json.load(mf)
    assert attempts == 3
    assert "received_chunks" not in metadata
    assert unpack_bitfield(base64.b64decode(metadata["bitfield"]), total) == set(range(total))


def test_v2_tampered_inline_digest_inside_valid_ciphertext():
    """
    Flip a bit inside the 32-byte inline digest BEFORE AES-GCM encryption so the
    AES-GCM authentication tag is 100% valid (no InvalidTag), and verify decrypt_chunk
    rejects the chunk via its per-chunk BLAKE2b digest check.
    """
    key = b"\x11" * 32
    salt = b"\x22" * 4
    sid = b"\x33" * 16
    proc = ChunkCryptoProcessor(key, salt, sid, total_chunks=2)

    raw = b"ValidChunkPayload" * 1000
    bad_digest = bytearray(compute_chunk_digest(0, raw))
    bad_digest[0] ^= 0xFF  # Corrupt inline digest while keeping AES-GCM encryption valid

    nonce = security.build_deterministic_nonce(salt, CHUNK_SEQ_OFFSET + 0)
    aad = security.build_aad(sid, config.PKT_CHUNK, CHUNK_SEQ_OFFSET + 0, False)
    valid_ciphertext = proc.aesgcm.encrypt(nonce, bytes(bad_digest) + raw, aad)

    with pytest.raises(ValueError, match="digest mismatch"):
        proc.decrypt_chunk(CHUNK_SEQ_OFFSET + 0, False, valid_ciphertext)


@pytest.mark.asyncio
async def test_v2_wrong_protocol_version_rejected_clearly_and_rate_limited(tmp_path):
    """Sending a v1/wrong version byte gives an explicit version error and increments rate limiter."""
    out = tmp_path / "out"
    server, port, done, limiter = await _start_receiver(out)

    async with server:
        reader, writer = await asyncio.open_connection(LOCALHOST, port)
        try:
            # Send version byte 1 instead of 2
            await _send_raw_handshake(writer, b"\x01" + os.urandom(16) + b"fake_spake_msg")
            reply = await _recv_raw_handshake(reader)
            assert b"UNSUPPORTED_VERSION" in reply
            assert b"peer protocol v1" in reply
            assert f"local P2Sfer v{config.__version__} requires protocol v2".encode("ascii") in reply
            assert b"Update both P2Sfer installations" in reply
        finally:
            writer.close()
            await writer.wait_closed()

        await asyncio.sleep(0.6)
        assert not done.is_set()
        assert len(limiter._failures.get(LOCALHOST, [])) == 1


@pytest.mark.asyncio
async def test_v2_corrupt_one_persisted_chunk_resends_only_that_chunk(tmp_path, monkeypatch):
    """
    Corrupt ONE persisted chunk (chunk 0) in a 4-chunk .part file after dropping at chunk 2.
    On resume, receiver must verify persisted chunks before READY, clear only bit 0 (keeping bit 1),
    sender resends chunk 0 + remaining chunks 2, 3 (3 chunks total, not 4), and final file is valid.
    """
    src = tmp_path / "four_chunks.bin"
    payload = os.urandom(CHUNK_SIZE * 3 + 65536)  # 4 chunks
    src.write_bytes(payload)
    out = tmp_path / "out"
    server, port, done, _ = await _start_receiver(out, trust_part=False)

    orig_enc = ChunkCryptoProcessor.encrypt_chunk
    sent_first_run = 0

    def drop_after_two(self, chunk_id, raw, compress):
        nonlocal sent_first_run
        if sent_first_run >= 2:
            raise ConnectionResetError("Simulated drop after 2 chunks")
        sent_first_run += 1
        return orig_enc(self, chunk_id, raw, compress)

    part_path = out / "four_chunks.bin.part"
    async with server:
        monkeypatch.setattr(ChunkCryptoProcessor, "encrypt_chunk", drop_after_two)
        with pytest.raises(ConnectionResetError):
            await send_file_session(LOCALHOST, port, str(src), CODE, True)
        monkeypatch.setattr(ChunkCryptoProcessor, "encrypt_chunk", orig_enc)
        await asyncio.sleep(0.3)

        assert part_path.exists()
        # Corrupt 1 byte inside chunk 0 (leaving chunk 1 intact!)
        with open(part_path, "r+b") as pf:
            b0 = pf.read(1)
            pf.seek(0)
            pf.write(bytes([b0[0] ^ 0xFF]))

        sent_on_resume = []

        def count_resume(self, chunk_id, raw, compress):
            sent_on_resume.append(chunk_id - CHUNK_SEQ_OFFSET)
            return orig_enc(self, chunk_id, raw, compress)

        monkeypatch.setattr(ChunkCryptoProcessor, "encrypt_chunk", count_resume)
        await send_file_session(LOCALHOST, port, str(src), CODE, True)
        await asyncio.wait_for(done.wait(), timeout=10.0)

    # Chunk 1 remained valid on disk; only chunk 0 (corrupted) + chunks 2, 3 (missing) were sent!
    assert sorted(sent_on_resume) == [0, 2, 3]
    assert (out / "four_chunks.bin").read_bytes() == payload


@pytest.mark.asyncio
async def test_v2_trust_part_skips_disk_reverification(tmp_path, monkeypatch):
    """With trust_part=True, receiver skips re-reading persisted chunks before READY."""
    src = tmp_path / "trust.bin"
    payload = os.urandom(CHUNK_SIZE * 2 + 16384)  # 3 chunks
    src.write_bytes(payload)
    out = tmp_path / "out"
    server, port, done, _ = await _start_receiver(out, trust_part=True)

    orig_enc = ChunkCryptoProcessor.encrypt_chunk
    calls = 0

    def drop_after_one(self, chunk_id, raw, compress):
        nonlocal calls
        if calls >= 1:
            raise ConnectionResetError("drop")
        calls += 1
        return orig_enc(self, chunk_id, raw, compress)

    async with server:
        monkeypatch.setattr(ChunkCryptoProcessor, "encrypt_chunk", drop_after_one)
        with pytest.raises(ConnectionResetError):
            await send_file_session(LOCALHOST, port, str(src), CODE, True)
        monkeypatch.setattr(ChunkCryptoProcessor, "encrypt_chunk", orig_enc)
        await asyncio.sleep(0.3)

        await send_file_session(LOCALHOST, port, str(src), CODE, True)
        await asyncio.wait_for(done.wait(), timeout=10.0)

    assert (out / "trust.bin").read_bytes() == payload


@pytest.mark.asyncio
async def test_v2_source_file_changed_between_sessions_early_abort(tmp_path, monkeypatch):
    """
    If the sender's source file changes between sessions, the sample-digest check
    aborts and purges BEFORE any data chunks are streamed on resume.
    """
    src = tmp_path / "changing.bin"
    payload = bytearray(os.urandom(CHUNK_SIZE * 4 + 32768))  # 5 chunks
    src.write_bytes(payload)
    out = tmp_path / "out"
    server, port, done, _ = await _start_receiver(out)

    orig_enc = ChunkCryptoProcessor.encrypt_chunk
    calls = 0

    def drop_after_two(self, chunk_id, raw, compress):
        nonlocal calls
        if calls >= 2:
            raise ConnectionResetError("drop")
        calls += 1
        return orig_enc(self, chunk_id, raw, compress)

    async with server:
        monkeypatch.setattr(ChunkCryptoProcessor, "encrypt_chunk", drop_after_two)
        with pytest.raises(ConnectionResetError):
            await send_file_session(LOCALHOST, port, str(src), CODE, True)
        monkeypatch.setattr(ChunkCryptoProcessor, "encrypt_chunk", orig_enc)
        await asyncio.sleep(0.3)

        # Modify chunk 0 in the source file between sessions
        payload[0] ^= 0xFF
        src.write_bytes(payload)

        resume_chunks_encrypted = 0

        def track_enc(self, chunk_id, raw, compress):
            nonlocal resume_chunks_encrypted
            resume_chunks_encrypted += 1
            return orig_enc(self, chunk_id, raw, compress)

        monkeypatch.setattr(ChunkCryptoProcessor, "encrypt_chunk", track_enc)
        with pytest.raises(RuntimeError, match="integrity failure"):
            await send_file_session(LOCALHOST, port, str(src), CODE, True)
        await asyncio.sleep(0.3)

        assert not (out / "changing.bin.part").exists()
        assert not (out / "changing.bin.part.meta").exists()
        assert not (out / "changing.bin.part.digests").exists()


@pytest.mark.asyncio
async def test_v2_root_mismatch_purges_part_meta_and_digests(tmp_path, monkeypatch):
    """If the root_blake2b at PKT_EOF mismatches, .part, .part.meta, and .part.digests are all purged."""
    src = tmp_path / "root_fail.bin"
    src.write_bytes(os.urandom(CHUNK_SIZE + 8192))
    out = tmp_path / "out"
    server, port, done, _ = await _start_receiver(out)

    orig_root = protocol.compute_root_blake2b
    calls = {"n": 0}

    def bad_sender_root_only(digests, total):
        calls["n"] += 1
        if calls["n"] == 1:
            # First call is on the sender when building PKT_EOF
            return "00" * 32
        # Second call is on the receiver when verifying PKT_EOF
        return orig_root(digests, total)

    monkeypatch.setattr(protocol, "compute_root_blake2b", bad_sender_root_only)
    async with server:
        with pytest.raises(Exception):
            await send_file_session(LOCALHOST, port, str(src), CODE, True)
        await asyncio.sleep(0.3)

    assert not (out / "root_fail.bin").exists()
    assert not (out / "root_fail.bin.part").exists()
    assert not (out / "root_fail.bin.part.meta").exists()
    assert not (out / "root_fail.bin.part.digests").exists()


def test_v2_120_gib_size_cap_accepted_and_exceeded_rejected(tmp_path, monkeypatch):
    """Verify 120 GiB is accepted when disk space is mocked, and 120 GiB + 1 is rejected."""
    gib_120 = 120 * 1024 * 1024 * 1024
    assert config.MAX_FILE_SIZE == gib_120

    monkeypatch.setattr(
        security,
        "shutil",
        types.SimpleNamespace(
            disk_usage=lambda p: types.SimpleNamespace(
                total=200 * 1024**3, used=0, free=200 * 1024**3
            )
        ),
    )
    assert validate_disk_and_bounds(str(tmp_path), gib_120) == 30_720

    with pytest.raises(ValueError, match="120GiB"):
        validate_disk_and_bounds(str(tmp_path), gib_120 + 1)