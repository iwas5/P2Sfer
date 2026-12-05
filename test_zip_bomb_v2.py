"""Protocol v2 zip-bomb test. The frame is built the v2 way (32-byte digest prefix + valid zstd body
with a CORRECT digest), so the ONLY thing that can reject the oversized chunk is the size cap."""

import pytest
import zstandard as zstd

from p2p_lan.config import CHUNK_SIZE, CHUNK_SEQ_OFFSET, PKT_CHUNK
from p2p_lan.security import build_aad, build_deterministic_nonce
from p2p_lan.chunker import ChunkCryptoProcessor, compute_chunk_digest

KEY, SALT, SID = b"\x42" * 32, b"\x99" * 4, b"\xaa" * 16


def _compressed_frame(proc, cid, plain_len):
    raw = b"\x00" * plain_len
    body = zstd.ZstdCompressor(level=3).compress(raw)
    digest = compute_chunk_digest(cid, raw)  # correct digest: only the size cap may reject this
    nonce = build_deterministic_nonce(SALT, CHUNK_SEQ_OFFSET + cid)
    aad = build_aad(SID, PKT_CHUNK, CHUNK_SEQ_OFFSET + cid, True)
    return proc.aesgcm.encrypt(nonce, digest + body, aad)


def test_v2_zip_bomb_is_rejected_by_the_size_cap_not_by_a_malformed_frame():
    proc = ChunkCryptoProcessor(KEY, SALT, SID, total_chunks=8)

    # Control: a valid compressed frame of exactly CHUNK_SIZE zeros decrypts fine.
    # This proves the frame construction is valid, so a failure below is due to the cap.
    ok = proc.decrypt_chunk(CHUNK_SEQ_OFFSET + 0, True, _compressed_frame(proc, 0, CHUNK_SIZE))
    assert bytes(ok) == b"\x00" * CHUNK_SIZE

    # Bomb: same construction, but it decompresses to CHUNK_SIZE + 4096 bytes.
    with pytest.raises((ValueError, zstd.ZstdError)):
        proc.decrypt_chunk(CHUNK_SEQ_OFFSET + 1, True, _compressed_frame(proc, 1, CHUNK_SIZE + 4096))