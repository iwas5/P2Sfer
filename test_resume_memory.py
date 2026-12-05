"""Regression test: resuming a transfer with a large already-received prefix must keep memory
bounded on BOTH sides (the overlapped hashing must not cache the new data in RAM)."""

import os
import time
import asyncio
import hashlib
import tracemalloc
import pytest

from p2p_lan import protocol
from p2p_lan.config import CHUNK_SIZE
from p2p_lan.chunker import ChunkCryptoProcessor
from p2p_lan.security import RateLimiter
from p2p_lan.protocol import send_file_session, handle_receiver_session

CODE = "4821-onyx-raven-delta"
LOCALHOST = "127.0.0.1"
TOTAL_CHUNKS = 64
DROP_AFTER = 16
MB = 1024 * 1024
LIMIT_MB = 260  # bounded design ~150 MB (both peers share this process); the leak reaches ~450 MB


class _SlowHash:
    """blake2b stand-in that is slower than the network, like hashing a 36 GB prefix would be."""

    def __init__(self):
        self._h = hashlib.blake2b()

    def update(self, data):
        time.sleep(0.1)
        self._h.update(data)

    def hexdigest(self):
        return self._h.hexdigest()


class _SlowHashlib:
    blake2b = _SlowHash

    def __getattr__(self, name):
        return getattr(hashlib, name)


@pytest.mark.asyncio
async def test_resume_with_large_prefix_keeps_memory_bounded(tmp_path, monkeypatch):
    src = tmp_path / "big.bin"
    with open(src, "wb") as f:
        for _ in range(TOTAL_CHUNKS):
            f.write(os.urandom(CHUNK_SIZE))
    out = tmp_path / "out"
    done = asyncio.Event()
    server = await asyncio.start_server(
        lambda r, w: handle_receiver_session(
            r, w, CODE, str(out), True, done, rate_limiter=RateLimiter()
        ),
        host=LOCALHOST, port=0,
    )
    port = server.sockets[0].getsockname()[1]

    orig = ChunkCryptoProcessor.encrypt_chunk
    calls = {"n": 0}

    def crashing(self, chunk_id, raw, compress):
        if calls["n"] >= DROP_AFTER:
            raise ConnectionResetError("Simulated mid-transfer connection drop")
        calls["n"] += 1
        return orig(self, chunk_id, raw, compress)

    async with server:
        monkeypatch.setattr(ChunkCryptoProcessor, "encrypt_chunk", crashing)
        with pytest.raises(ConnectionResetError):
            await send_file_session(LOCALHOST, port, str(src), CODE, True)
        monkeypatch.setattr(ChunkCryptoProcessor, "encrypt_chunk", orig)
        await asyncio.sleep(0.5)

        _orig_digest = protocol.compute_chunk_digest

        def _slow_digest(cid, raw):
            time.sleep(0.1)
            return _orig_digest(cid, raw)

        monkeypatch.setattr(protocol, "compute_chunk_digest", _slow_digest)
        tracemalloc.start()
        tracemalloc.reset_peak()
        try:
            await send_file_session(LOCALHOST, port, str(src), CODE, True)
            await asyncio.wait_for(done.wait(), timeout=40.0)
            peak_mb = tracemalloc.get_traced_memory()[1] / MB
        finally:
            tracemalloc.stop()

    assert (out / "big.bin").stat().st_size == TOTAL_CHUNKS * CHUNK_SIZE
    assert peak_mb < LIMIT_MB, (
        f"peak traced memory during resume was {peak_mb:.0f} MB (limit {LIMIT_MB} MB): "
        "new chunks are being cached in RAM while the already-received prefix is re-hashed"
    )