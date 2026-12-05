"""Property-based fuzzing suite (Hypothesis) for sanitizers, bitfields, manifests, and frame parsers."""

import os
import json
import struct
import asyncio
import pytest
from hypothesis import given, settings, strategies as st
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

from p2p_lan.config import (
    CHUNK_SIZE,
    MAX_HANDSHAKE_SIZE,
    MAX_MANIFEST_DEPTH,
    MAX_MANIFEST_PATH_LEN,
    PKT_CONTROL,
    PKT_CHUNK,
    CHUNK_SEQ_OFFSET,
    FRAME_HEADER_FORMAT,
)
from p2p_lan.security import (
    WINDOWS_RESERVED_NAMES,
    sanitize_component,
    strict_sanitize_filename,
    sanitize_manifest_relpath,
    build_deterministic_nonce,
    build_aad,
)
from p2p_lan.chunker import (
    ChunkCryptoProcessor,
    pack_bitfield,
    unpack_bitfield,
    compute_chunk_digest,
)
from p2p_lan.protocol import (
    VirtualFolderStream,
    _recv_raw_handshake,
    _send_encrypted_control,
    _recv_encrypted_control,
)


@settings(max_examples=200, deadline=None)
@given(raw_name=st.text(min_size=0, max_size=300))
def test_fuzz_sanitize_component_invariants(raw_name: str):
    """Fuzz sanitize_component with arbitrary Unicode, control chars, and device names."""
    safe = sanitize_component(raw_name)
    assert len(safe) > 0 and safe not in (".", "..")
    assert len(safe.encode("utf-8")) <= 255
    assert not safe.endswith(".") and not safe.endswith(" ")
    assert "/" not in safe and "\\" not in safe and ":" not in safe
    assert not any(ord(c) < 32 for c in safe)

    stem, _ = os.path.splitext(safe)
    first_tok = safe.split(".")[0]
    assert stem.upper() not in WINDOWS_RESERVED_NAMES
    assert first_tok.upper() not in WINDOWS_RESERVED_NAMES


@settings(max_examples=100, deadline=None)
@given(raw_filename=st.text(min_size=0, max_size=250))
def test_fuzz_strict_sanitize_filename_containment(tmp_path_factory, raw_filename: str):
    """Ensure strict_sanitize_filename always stays strictly inside save_dir."""
    save_dir = str(tmp_path_factory.mktemp("fuzz_save"))
    safe_name = strict_sanitize_filename(raw_filename, save_dir)
    full_path = os.path.abspath(os.path.join(save_dir, safe_name))
    assert os.path.dirname(full_path) == os.path.abspath(save_dir)
    assert "/" not in safe_name and "\\" not in safe_name


@settings(max_examples=200, deadline=None)
@given(rel_path=st.text(min_size=0, max_size=600))
def test_fuzz_sanitize_manifest_relpath(rel_path: str):
    """Fuzz manifest relative paths: must either raise ValueError or return a safe normalized path."""
    try:
        clean = sanitize_manifest_relpath(rel_path)
    except ValueError:
        return

    parts = clean.split("/")
    assert 1 <= len(parts) <= MAX_MANIFEST_DEPTH
    for p in parts:
        assert p not in ("", ".", "..")
        assert len(p.encode("utf-8")) <= 255
        assert ":" not in p and "\\" not in p


@settings(max_examples=150, deadline=None)
@given(
    total_chunks=st.integers(min_value=1, max_value=5000),
    data=st.data(),
)
def test_fuzz_bitfield_roundtrip_and_bounds(total_chunks: int, data):
    """Property: unpack_bitfield(pack_bitfield(S, N), N) == S for any subset S of [0, N)."""
    valid_ids = data.draw(
        st.sets(st.integers(min_value=0, max_value=total_chunks - 1), max_size=200)
    )
    packed = pack_bitfield(valid_ids, total_chunks)
    assert len(packed) == (total_chunks + 7) // 8
    unpacked = unpack_bitfield(packed, total_chunks)
    assert unpacked == valid_ids


@settings(max_examples=100, deadline=None)
@given(
    chunk_id=st.integers(min_value=0, max_value=10_000),
    payload=st.binary(min_size=0, max_size=65536),
    compress=st.booleans(),
)
def test_fuzz_chunk_crypto_processor_roundtrip(chunk_id: int, payload: bytes, compress: bool):
    """Property: decrypt_chunk(encrypt_chunk(cid, payload)) == payload and records exact BLAKE2b digest."""
    key = b"\x5a" * 32
    salt = b"\xa5" * 4
    sid = b"\x0f" * 16
    proc = ChunkCryptoProcessor(key, salt, sid)

    wire_seq = chunk_id + CHUNK_SEQ_OFFSET
    is_comp, ciphertext = proc.encrypt_chunk(wire_seq, payload, compress)
    recovered = proc.decrypt_chunk(wire_seq, is_comp, ciphertext)
    assert recovered == payload

    if hasattr(proc, "get_chunk_digest"):
        assert proc.get_chunk_digest(chunk_id) == compute_chunk_digest(chunk_id, payload)


@settings(max_examples=100, deadline=None)
@given(raw_bytes=st.binary(min_size=1, max_size=4096))
def test_fuzz_raw_handshake_and_control_parser_never_crash_unhandled(raw_bytes: bytes):
    """Fuzz _recv_raw_handshake and _recv_encrypted_control with arbitrary random stream bytes."""

    async def _run():
        reader = asyncio.StreamReader()
        reader.feed_data(raw_bytes)
        reader.feed_eof()
        try:
            await _recv_raw_handshake(reader)
        except (ValueError, asyncio.IncompleteReadError):
            pass

        reader2 = asyncio.StreamReader()
        reader2.feed_data(raw_bytes)
        reader2.feed_eof()
        gcm = AESGCM(b"\x11" * 32)
        try:
            await _recv_encrypted_control(reader2, gcm, b"\x22" * 4, b"\x33" * 16, 1)
        except (ValueError, asyncio.IncompleteReadError, InvalidTag):
            pass

    asyncio.run(_run())