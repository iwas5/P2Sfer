"""Extended wire-level attack, rate-limit, disk-guard, and self-healing resume tests (Protocol v2)."""

import os
import stat
import types
import struct
import asyncio
from pathlib import Path
import pytest

from p2p_lan import protocol, security
from p2p_lan.config import (
    CHUNK_SIZE,
    MAX_FILE_SIZE,
    SAFETY_DISK_BUFFER,
    MAX_ENCRYPTED_CHUNK_SIZE,
    MAX_MANIFEST_FILES,
    PKT_CHUNK,
    FRAME_HEADER_FORMAT,
    RATE_LIMIT_BLOCK_SECONDS,
)
from p2p_lan.security import RateLimiter, TOFUManager, validate_disk_and_bounds
from p2p_lan.chunker import ChunkCryptoProcessor, compute_chunk_digest
from p2p_lan.protocol import (
    VirtualFolderStream,
    send_file_session,
    handle_receiver_session,
)

CODE = "7391-tiger-falcon-oak"
LOCALHOST = "127.0.0.1"


class _TamperStruct:
    """Proxy around the stdlib struct module that rewrites PKT_CHUNK headers on the wire."""

    def __init__(self, transform):
        self._transform = transform

    def pack(self, fmt, *args):
        if fmt == FRAME_HEADER_FORMAT and len(args) == 4 and args[0] == PKT_CHUNK:
            args = self._transform(*args)
        return struct.pack(fmt, *args)

    def __getattr__(self, name):
        return getattr(struct, name)


async def _start_receiver(out_dir, code=CODE, limiter=None):
    done = asyncio.Event()
    limiter = limiter or RateLimiter()
    server = await asyncio.start_server(
        lambda r, w: handle_receiver_session(
            r, w, code, str(out_dir), True, done, rate_limiter=limiter
        ),
        host=LOCALHOST,
        port=0,
    )
    port = server.sockets[0].getsockname()[1]
    return server, port, done, limiter


@pytest.mark.asyncio
async def test_wrong_pairing_code_rejected_and_receiver_survives(tmp_path):
    src = tmp_path / "ok.bin"
    payload = os.urandom(64 * 1024)
    src.write_bytes(payload)
    out = tmp_path / "out"
    server, port, done, _ = await _start_receiver(out)

    async with server:
        with pytest.raises(PermissionError):
            await send_file_session(LOCALHOST, port, str(src), "0000-wrong-code-here", True)
        assert not done.is_set()
        assert not (out / "ok.bin").exists()

        await send_file_session(LOCALHOST, port, str(src), CODE, True)
        await asyncio.wait_for(done.wait(), timeout=5.0)

    assert (out / "ok.bin").read_bytes() == payload


@pytest.mark.asyncio
async def test_out_of_bounds_chunk_id_on_the_wire(tmp_path, monkeypatch):
    """Sender rewrites chunk_id in the wire header to 999999 -> receiver rejects before disk seek."""
    src = tmp_path / "f.bin"
    src.write_bytes(os.urandom(32 * 1024))
    out = tmp_path / "out"
    server, port, done, _ = await _start_receiver(out)

    monkeypatch.setattr(
        protocol,
        "struct",
        _TamperStruct(lambda pt, cid, comp, plen: (pt, 999_999, comp, plen)),
    )
    async with server:
        with pytest.raises(Exception):
            await send_file_session(LOCALHOST, port, str(src), CODE, True)
        await asyncio.sleep(0.2)
        assert not done.is_set()
        assert not (out / "f.bin").exists()


@pytest.mark.asyncio
async def test_oversized_chunk_frame_header_on_the_wire(tmp_path, monkeypatch):
    """Sender advertises payload_len > MAX_ENCRYPTED_CHUNK_SIZE -> receiver drops before allocating."""
    src = tmp_path / "f.bin"
    src.write_bytes(os.urandom(32 * 1024))
    out = tmp_path / "out"
    server, port, done, _ = await _start_receiver(out)

    monkeypatch.setattr(
        protocol,
        "struct",
        _TamperStruct(
            lambda pt, cid, comp, plen: (pt, cid, comp, MAX_ENCRYPTED_CHUNK_SIZE + 4096)
        ),
    )
    async with server:
        with pytest.raises(Exception):
            await send_file_session(LOCALHOST, port, str(src), CODE, True)
        await asyncio.sleep(0.2)
        assert not done.is_set()
        assert not (out / "f.bin").exists()


@pytest.mark.asyncio
async def test_bitflip_in_chunk_payload_on_the_wire(tmp_path, monkeypatch):
    """Flip one bit in the encrypted chunk bytes on the wire -> receiver AES-GCM InvalidTag."""
    src = tmp_path / "f.bin"
    src.write_bytes(os.urandom(128 * 1024))
    out = tmp_path / "out"
    server, port, done, _ = await _start_receiver(out)

    orig = ChunkCryptoProcessor.encrypt_chunk

    def corrupting(self, chunk_id, raw, compress):
        is_comp, enc = orig(self, chunk_id, raw, compress)
        ba = bytearray(enc)
        ba[len(ba) // 2] ^= 0x01
        return is_comp, bytes(ba)

    monkeypatch.setattr(ChunkCryptoProcessor, "encrypt_chunk", corrupting)
    async with server:
        with pytest.raises(Exception):
            await send_file_session(LOCALHOST, port, str(src), CODE, True)
        await asyncio.sleep(0.2)
        assert not done.is_set()
        assert not (out / "f.bin").exists()


@pytest.mark.asyncio
async def test_aad_compression_flag_mismatch_on_the_wire(tmp_path, monkeypatch):
    """Flip the is_compressed boolean in the wire header -> AAD mismatch rejected by AES-GCM."""
    src = tmp_path / "f.bin"
    src.write_bytes(b"CompressibleTextPayload" * 2000)
    out = tmp_path / "out"
    server, port, done, _ = await _start_receiver(out)

    monkeypatch.setattr(
        protocol,
        "struct",
        _TamperStruct(lambda pt, cid, comp, plen: (pt, cid, not comp, plen)),
    )
    async with server:
        with pytest.raises(Exception):
            await send_file_session(LOCALHOST, port, str(src), CODE, True)
        await asyncio.sleep(0.2)
        assert not done.is_set()
        assert not (out / "f.bin").exists()


@pytest.mark.asyncio
async def test_replay_duplicate_chunk_id_on_the_wire(tmp_path, monkeypatch):
    """Force the second chunk on the wire to reuse chunk_id 0 -> rejected by duplicate/replay guard."""
    src = tmp_path / "two_chunks.bin"
    src.write_bytes(os.urandom(CHUNK_SIZE + 16384))
    out = tmp_path / "out"
    server, port, done, _ = await _start_receiver(out)

    monkeypatch.setattr(
        protocol,
        "struct",
        _TamperStruct(lambda pt, cid, comp, plen: (pt, 0, comp, plen)),
    )
    async with server:
        with pytest.raises(Exception):
            await send_file_session(LOCALHOST, port, str(src), CODE, True)
        await asyncio.sleep(0.2)
        assert not done.is_set()
        assert not (out / "two_chunks.bin").exists()


@pytest.mark.asyncio
async def test_hostile_folder_manifest_over_the_wire(tmp_path, monkeypatch):
    """Inject a hostile traversal path into the wire manifest -> rejected before any file creation."""
    folder = tmp_path / "src_folder"
    folder.mkdir()
    (folder / "legit.txt").write_bytes(b"hello world")
    out = tmp_path / "out"
    server, port, done, _ = await _start_receiver(out)

    monkeypatch.setattr(
        protocol,
        "batch_manifest_by_bytes",
        lambda manifest, *a, **k: [[{"path": "../../evil_escape.exe", "size": 11}]],
    )
    async with server:
        with pytest.raises(Exception):
            await send_file_session(LOCALHOST, port, str(folder), CODE, True)
        await asyncio.sleep(0.2)
        assert not done.is_set()
        assert not (tmp_path / "evil_escape.exe").exists()


@pytest.mark.asyncio
async def test_tofu_conflict_during_live_handshake(tmp_path, monkeypatch):
    """Pre-seed a conflicting public key for the peer_id -> live handshake aborts with PermissionError."""
    tofu_dir = tmp_path / "tofu_store"
    monkeypatch.setattr(Path, "home", lambda: tmp_path)

    tm = TOFUManager(config_dir=tmp_path / ".p2p_lan")
    real_pub_hex = tm.get_public_bytes().hex()
    peer_id = tm.peer_id_from_pub(real_pub_hex)
    # Save a bogus public key under our own peer_id so loopback handshake sees CONFLICT
    tm.save_trusted_peer(peer_id, "ff" * 32)

    src = tmp_path / "f.bin"
    src.write_bytes(b"secret data")
    out = tmp_path / "out"
    server, port, done, _ = await _start_receiver(out)

    async with server:
        with pytest.raises(PermissionError):
            await send_file_session(LOCALHOST, port, str(src), CODE, True)
        assert not done.is_set()


def test_disk_and_size_bounds_unit(tmp_path, monkeypatch):
    d = str(tmp_path)
    assert validate_disk_and_bounds(d, 0) == 0  # zero-size totals are allowed (empty-file folders)
    with pytest.raises(ValueError):
        validate_disk_and_bounds(d, -5)
    with pytest.raises(ValueError):
        validate_disk_and_bounds(d, MAX_FILE_SIZE + 1)

    fake_free = 100 * 1024 * 1024  # 100 MB free (< 500 MB safety buffer)
    monkeypatch.setattr(
        security,
        "shutil",
        types.SimpleNamespace(
            disk_usage=lambda p: types.SimpleNamespace(
                total=fake_free, used=0, free=fake_free
            )
        ),
    )
    with pytest.raises(MemoryError):
        validate_disk_and_bounds(d, 1024)

    just_over = fake_free - SAFETY_DISK_BUFFER + 1
    big_free = 10 * 1024 * 1024 * 1024
    monkeypatch.setattr(
        security,
        "shutil",
        types.SimpleNamespace(
            disk_usage=lambda p: types.SimpleNamespace(
                total=big_free, used=0, free=big_free
            )
        ),
    )
    assert validate_disk_and_bounds(d, big_free - SAFETY_DISK_BUFFER) > 0
    with pytest.raises(MemoryError):
        validate_disk_and_bounds(d, big_free - SAFETY_DISK_BUFFER + 1)


@pytest.mark.asyncio
async def test_insufficient_disk_space_rejected_before_any_data(tmp_path, monkeypatch):
    src = tmp_path / "f.bin"
    src.write_bytes(os.urandom(64 * 1024))
    out = tmp_path / "out"
    server, port, done, _ = await _start_receiver(out)

    monkeypatch.setattr(
        security,
        "shutil",
        types.SimpleNamespace(
            disk_usage=lambda p: types.SimpleNamespace(
                total=1000, used=900, free=100
            )
        ),
    )
    async with server:
        with pytest.raises(RuntimeError, match="Insufficient free disk space"):
            await send_file_session(LOCALHOST, port, str(src), CODE, True)
        assert not done.is_set()
        assert not out.exists() or list(out.iterdir()) == []


@pytest.mark.asyncio
async def test_corrupted_partial_is_purged_and_retry_self_heals(tmp_path, monkeypatch):
    """
    Drop after 2 chunks on a 3-chunk file, corrupt chunk 0 in BOTH .part and .part.digests
    (simulating a stale/mismatched partial state), verify the next resume attempt detects
    the sample digest mismatch and purges .part + .part.meta + .part.digests, and a third
    run self-heals cleanly.
    """
    src = tmp_path / "resumable.bin"
    payload = os.urandom(CHUNK_SIZE * 2 + 32768)  # 3 chunks
    src.write_bytes(payload)
    out = tmp_path / "out"
    server, port, done, _ = await _start_receiver(out)

    orig = ChunkCryptoProcessor.encrypt_chunk
    calls = {"n": 0}

    def drop_after_2(self, chunk_id, raw, compress):
        if calls["n"] >= 2:
            raise ConnectionResetError("simulated drop")
        calls["n"] += 1
        return orig(self, chunk_id, raw, compress)

    part = out / "resumable.bin.part"
    meta = out / "resumable.bin.part.meta"
    digests_file = out / "resumable.bin.part.digests"

    async with server:
        monkeypatch.setattr(ChunkCryptoProcessor, "encrypt_chunk", drop_after_2)
        with pytest.raises(ConnectionResetError):
            await send_file_session(LOCALHOST, port, str(src), CODE, True)
        monkeypatch.setattr(ChunkCryptoProcessor, "encrypt_chunk", orig)
        await asyncio.sleep(0.3)

        assert part.exists() and meta.exists() and digests_file.exists()
        if os.name == "posix":
            assert stat.S_IMODE(part.stat().st_mode) == 0o600

        # Corrupt chunk 0 in BOTH .part and .part.digests so pre-READY disk check passes,
        # forcing the sample-digest / root check to detect the mismatch and purge all three files.
        with open(part, "r+b") as f:
            chunk0 = bytearray(f.read(CHUNK_SIZE))
            chunk0[0] ^= 0xFF
            f.seek(0)
            f.write(chunk0)
        with open(digests_file, "r+b") as df:
            df.seek(0)
            df.write(compute_chunk_digest(0, bytes(chunk0)))

        # Second attempt must fail and purge .part, .part.meta, and .part.digests
        with pytest.raises(RuntimeError):
            await send_file_session(LOCALHOST, port, str(src), CODE, True)
        await asyncio.sleep(0.3)
        assert not part.exists()
        assert not meta.exists()
        assert not digests_file.exists()
        assert not (out / "resumable.bin").exists()

        # Third attempt starts fresh and succeeds
        await send_file_session(LOCALHOST, port, str(src), CODE, True)
        await asyncio.wait_for(done.wait(), timeout=5.0)

    assert (out / "resumable.bin").read_bytes() == payload


def test_rate_limiter_backoff_block_and_recovery(monkeypatch):
    now = {"t": 1000.0}
    monkeypatch.setattr(
        security, "time", types.SimpleNamespace(monotonic=lambda: now["t"])
    )
    rl = RateLimiter()
    ip = "192.168.1.50"

    assert rl.check_allowed(ip) == (True, 0.0)
    b1 = rl.record_failure(ip)
    b2 = rl.record_failure(ip)
    b3 = rl.record_failure(ip)
    b4 = rl.record_failure(ip)
    assert (b1, b2, b3, b4) == (0.5, 1.0, 2.0, 4.0)
    assert rl.check_allowed(ip)[0] is True

    # 5th failure triggers temporary IP block
    b5 = rl.record_failure(ip)
    assert b5 == 5.0
    allowed, rem = rl.check_allowed(ip)
    assert allowed is False and rem == pytest.approx(RATE_LIMIT_BLOCK_SECONDS)

    # After block window expires, IP is allowed again
    now["t"] += RATE_LIMIT_BLOCK_SECONDS + 0.1
    assert rl.check_allowed(ip) == (True, 0.0)

    # record_success clears state
    rl.record_failure(ip)
    rl.record_success(ip)
    assert rl.record_failure(ip) == 0.5


@pytest.mark.asyncio
async def test_blocked_ip_is_refused_even_with_correct_code(tmp_path):
    src = tmp_path / "f.bin"
    src.write_bytes(os.urandom(16 * 1024))
    out = tmp_path / "out"
    limiter = RateLimiter()
    for _ in range(5):
        limiter.record_failure(LOCALHOST)

    server, port, done, _ = await _start_receiver(out, limiter=limiter)
    async with server:
        with pytest.raises(Exception):
            await send_file_session(LOCALHOST, port, str(src), CODE, True)
        assert not done.is_set()
        assert not (out / "f.bin").exists()