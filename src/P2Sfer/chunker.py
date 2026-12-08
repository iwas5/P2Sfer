"""Streaming Zstd compression, AES-256-GCM + per-chunk BLAKE2b digests, and crash-safe ResumeTracker."""

import os
import time
import json
import base64
import logging
import hashlib
import tempfile
import threading
import zstandard as zstd
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import (
    CHUNK_SIZE,
    CHUNK_DIGEST_SIZE,
    CHUNK_SEQ_OFFSET,
    PKT_CHUNK,
    SKIP_COMPRESSION_EXTENSIONS,
)
from .security import (
    build_deterministic_nonce,
    build_aad,
    sanitize_component,
)

logger = logging.getLogger(__name__)


def pack_bitfield(received_chunks: set[int] | list[int], total_chunks: int) -> bytes:
    """Pack a set of received chunk indices [0, total_chunks) into a compact byte bitfield."""
    if total_chunks <= 0:
        return b""
    num_bytes = (total_chunks + 7) // 8
    bf = bytearray(num_bytes)
    for cid in received_chunks:
        if 0 <= cid < total_chunks:
            bf[cid >> 3] |= 1 << (cid & 7)
    return bytes(bf)


def unpack_bitfield(raw_bf: bytes, total_chunks: int) -> set[int]:
    """
    Unpack a compact byte bitfield into a set of received chunk indices.
    Raises ValueError if the byte length does not match ceil(total_chunks / 8),
    and ignores any trailing high bits >= total_chunks in the final byte.
    """
    if total_chunks <= 0:
        if len(raw_bf) != 0:
            raise ValueError("Bitfield must be empty when total_chunks is 0.")
        return set()
    expected_bytes = (total_chunks + 7) // 8
    if len(raw_bf) != expected_bytes:
        raise ValueError(
            f"Invalid bitfield byte length: got {len(raw_bf)}, expected {expected_bytes}."
        )
    out: set[int] = set()
    for cid in range(total_chunks):
        if raw_bf[cid >> 3] & (1 << (cid & 7)):
            out.add(cid)
    return out


def should_compress(filepath: str, sample_bytes: bytes | None = None) -> bool:
    """Skip compression for known pre-compressed extensions or high-entropy 64KB probe."""
    _, ext = os.path.splitext(filepath.lower())
    if ext in SKIP_COMPRESSION_EXTENSIONS:
        return False
    if sample_bytes and len(sample_bytes) >= 4096:
        probe = sample_bytes[:65536]
        cctx = zstd.ZstdCompressor(level=1)
        compressed = cctx.compress(probe)
        if len(compressed) >= len(probe) * 0.97:
            return False
    return True


def compute_chunk_digest(logical_cid: int, raw_chunk: bytes) -> bytes:
    """
    Compute domain-separated 32-byte BLAKE2b digest for chunk `logical_cid`.
    No fallback branch is permitted so digests are strictly canonical.
    """
    return hashlib.blake2b(
        raw_chunk,
        digest_size=CHUNK_DIGEST_SIZE,
        person=b"p2p-chunk-v2",
        salt=logical_cid.to_bytes(8, "big"),
    ).digest()


def compute_root_blake2b(digests: list[bytes] | bytes, total_chunks: int) -> str:
    """Compute hex-encoded 32-byte root BLAKE2b over concatenated per-chunk digests."""
    joined = b"".join(digests) if isinstance(digests, list) else digests
    return hashlib.blake2b(
        joined,
        digest_size=CHUNK_DIGEST_SIZE,
        person=b"p2p-root-v2",
        salt=total_chunks.to_bytes(8, "big"),
    ).hexdigest()


def compute_file_blake2b(filepath: str) -> str:
    """Compute legacy v1 full-file sequential BLAKE2b digest."""
    h = hashlib.blake2b()
    with open(filepath, "rb") as f:
        while chunk := f.read(CHUNK_SIZE):
            h.update(chunk)
    return h.hexdigest()


class ChunkCryptoProcessor:
    """
    Thread-safe chunk encryptor/decryptor binding session_id, packet type,
    chunk sequence number, compression flag, and Protocol v2 inline 32B BLAKE2b digest.
    """

    def __init__(
        self,
        key: bytes,
        salt_4b: bytes,
        session_id: bytes,
        proto_ver: int = 2,
        total_chunks: int = 0,
    ):
        self.aesgcm = AESGCM(key)
        self.salt_4b = salt_4b
        self.session_id = session_id
        self.proto_ver = proto_ver
        self.total_chunks = total_chunks
        self._tls = threading.local()
        self._digests_lock = threading.Lock()
        self._chunk_digests: dict[int, bytes] = {}

    def _get_compressor(self) -> zstd.ZstdCompressor:
        if not hasattr(self._tls, "cctx"):
            self._tls.cctx = zstd.ZstdCompressor(level=3)
        return self._tls.cctx

    def _get_decompressor(self) -> zstd.ZstdDecompressor:
        if not hasattr(self._tls, "dctx"):
            self._tls.dctx = zstd.ZstdDecompressor()
        return self._tls.dctx

    def record_digest(self, logical_cid: int, digest: bytes):
        with self._digests_lock:
            self._chunk_digests[logical_cid] = digest

    def get_chunk_digest(self, logical_cid: int) -> bytes | None:
        with self._digests_lock:
            return self._chunk_digests.get(logical_cid)

    def compute_root_hexdigest(self, total_chunks: int | None = None) -> str:
        total = total_chunks if total_chunks is not None else self.total_chunks
        with self._digests_lock:
            ordered = [self._chunk_digests.get(i, b"\x00" * CHUNK_DIGEST_SIZE) for i in range(total)]
        return compute_root_blake2b(ordered, total)

    def encrypt_chunk(
        self,
        chunk_seq_id: int,
        raw_data: bytes,
        compress: bool = True,
    ) -> tuple[bool, bytes]:
        """
        Compress (if beneficial), prepend 32-byte per-chunk digest (v2),
        and encrypt under AES-256-GCM with deterministic nonce and AAD.
        """
        logical_cid = (
            chunk_seq_id - CHUNK_SEQ_OFFSET
            if chunk_seq_id >= CHUNK_SEQ_OFFSET
            else chunk_seq_id
        )
        is_compressed = False
        body = raw_data

        if compress and len(raw_data) > 0:
            comp_bytes = self._get_compressor().compress(raw_data)
            if len(comp_bytes) < len(raw_data):
                body = comp_bytes
                is_compressed = True

        if self.proto_ver >= 2:
            d_i = compute_chunk_digest(logical_cid, raw_data)
            plaintext = d_i + body
            self._tls.last_digest = d_i
            self.record_digest(logical_cid, d_i)
        else:
            plaintext = body

        nonce = build_deterministic_nonce(self.salt_4b, chunk_seq_id)
        aad = build_aad(self.session_id, PKT_CHUNK, chunk_seq_id, is_compressed)
        ciphertext = self.aesgcm.encrypt(nonce, plaintext, aad)
        return is_compressed, ciphertext

    def decrypt_chunk(
        self,
        chunk_seq_id: int,
        is_compressed: bool,
        encrypted_payload: bytes,
        expected_len: int | None = None,
    ) -> bytes:
        """
        Authenticate and decrypt a chunk, enforce max_output_size=CHUNK_SIZE,
        verify the inline 32-byte BLAKE2b digest (v2), and enforce exact chunk length.
        """
        logical_cid = (
            chunk_seq_id - CHUNK_SEQ_OFFSET
            if chunk_seq_id >= CHUNK_SEQ_OFFSET
            else chunk_seq_id
        )
        nonce = build_deterministic_nonce(self.salt_4b, chunk_seq_id)
        aad = build_aad(self.session_id, PKT_CHUNK, chunk_seq_id, is_compressed)
        plaintext = self.aesgcm.decrypt(nonce, encrypted_payload, aad)

        if self.proto_ver >= 2:
            if len(plaintext) < CHUNK_DIGEST_SIZE:
                raise ValueError("Security Alert: Decrypted v2 chunk missing 32-byte digest header.")
            claimed_digest = plaintext[:CHUNK_DIGEST_SIZE]
            body = plaintext[CHUNK_DIGEST_SIZE:]
        else:
            claimed_digest = b""
            body = plaintext

        if is_compressed:
            try:
                frame_params = zstd.get_frame_parameters(body)
                if (
                    frame_params.content_size != zstd.CONTENTSIZE_UNKNOWN
                    and frame_params.content_size > CHUNK_SIZE
                ):
                    raise ValueError(
                        f"Security Alert: Zstd frame declares content size ({frame_params.content_size} B) > CHUNK_SIZE."
                    )
            except zstd.ZstdError as exc:
                raise ValueError(f"Security Alert: Corrupt Zstd frame header: {exc}") from exc

            raw_data = self._get_decompressor().decompress(body, max_output_size=CHUNK_SIZE)
            if len(raw_data) > CHUNK_SIZE:
                raise ValueError(
                    f"Security Alert: Decompressed chunk exceeds CHUNK_SIZE ({len(raw_data)} B)."
                )
        else:
            if len(body) > CHUNK_SIZE:
                raise ValueError(f"Security Alert: Uncompressed chunk exceeds CHUNK_SIZE ({len(body)} B).")
            raw_data = body

        if expected_len is not None and len(raw_data) != expected_len:
            raise ValueError(
                f"Security Alert: Chunk {logical_cid} length mismatch "
                f"(got {len(raw_data)} B, expected {expected_len} B)."
            )

        if self.proto_ver >= 2:
            actual_digest = compute_chunk_digest(logical_cid, raw_data)
            if actual_digest != claimed_digest:
                raise ValueError(f"Security Alert: Per-chunk BLAKE2b digest mismatch on chunk {logical_cid}.")
            self._tls.last_digest = actual_digest
            self.record_digest(logical_cid, actual_digest)

        return raw_data


class ResumeTracker:
    """
    Crash-safe transfer state manager using `<safe_name>.part`, `<safe_name>.part.meta`,
    and `<safe_name>.part.digests` (32B * total_chunks).
    """

    CHECKPOINT_CHUNK_INTERVAL = 25
    CHECKPOINT_TIME_INTERVAL = 1.5

    def __init__(
        self,
        save_dir: str,
        raw_filename: str,
        file_size: int,
        total_chunks: int,
        is_folder: bool = False,
        expected_root_blake2b: str = "",
    ):
        self.save_dir = os.path.abspath(save_dir)
        os.makedirs(self.save_dir, exist_ok=True)
        base = sanitize_component(
            os.path.basename(raw_filename.replace("\\", "/")),
            fallback="unnamed_transfer.bin",
        )
        self.safe_base = base
        self.file_size = file_size
        self.total_chunks = total_chunks
        self.is_folder = is_folder
        self.expected_root_blake2b = expected_root_blake2b or ""

        self.part_path = os.path.join(self.save_dir, f"{base}.part")
        self.meta_path = os.path.join(self.save_dir, f"{base}.part.meta")
        self.digests_path = os.path.join(self.save_dir, f"{base}.part.digests")

        self._lock = threading.Lock()
        self.received_chunks: set[int] = set()
        self._digests = bytearray(self.total_chunks * CHUNK_DIGEST_SIZE)
        self._chunks_since_save = 0
        self._last_save_time = time.monotonic()
        self.source_changed_reset = False

        self._load_or_init()

    def _open_restricted_file(self, path: str, target_size: int | None = None):
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_BINARY", 0)
        fd = os.open(path, flags, 0o600)
        os.close(fd)
        try:
            os.chmod(path, 0o600)
        except OSError as exc:
            logger.debug("chmod 0600 skipped on %s: %s", path, exc)
        if target_size is not None and os.path.getsize(path) != target_size:
            with open(path, "r+b") as f:
                f.truncate(target_size)

    def _load_or_init(self):
        if os.path.exists(self.meta_path):
            try:
                with open(self.meta_path, "r", encoding="utf-8") as mf:
                    meta = json.load(mf)
                stored_root = meta.get("root_blake2b", "")
                if (
                    self.expected_root_blake2b
                    and stored_root
                    and stored_root != self.expected_root_blake2b
                ):
                    logger.warning(
                        "Source file changed since partial transfer (root hash mismatch); restarting cleanly."
                    )
                    self.source_changed_reset = True
                    self.purge_corrupted()
                elif (
                    meta.get("file_size") == self.file_size
                    and meta.get("total_chunks") == self.total_chunks
                ):
                    part_ok = self.is_folder or (
                        os.path.exists(self.part_path)
                        and os.path.getsize(self.part_path) <= self.file_size
                    )
                    if part_ok:
                        if "bitfield" in meta:
                            raw_bf = base64.b64decode(meta["bitfield"])
                            self.received_chunks = unpack_bitfield(raw_bf, self.total_chunks)
                        else:
                            self.received_chunks = {
                                int(c)
                                for c in meta.get("received_chunks", [])
                                if 0 <= int(c) < self.total_chunks
                            }
                        if os.path.exists(self.digests_path):
                            with open(self.digests_path, "rb") as df:
                                raw_dig = df.read()
                            if len(raw_dig) == len(self._digests):
                                self._digests[:] = raw_dig
                                # Clear any bit whose stored 32-byte digest in the sidecar is all zeros
                                zero_digest = b"\x00" * CHUNK_DIGEST_SIZE
                                valid_With_digest = set()
                                for cid in self.received_chunks:
                                    start = cid * CHUNK_DIGEST_SIZE
                                    if bytes(self._digests[start : start + CHUNK_DIGEST_SIZE]) != zero_digest:
                                        valid_With_digest.add(cid)
                                self.received_chunks = valid_With_digest
                            else:
                                self.received_chunks.clear()
                        else:
                            self.received_chunks.clear()
            except Exception as exc:
                logger.warning("Failed to load resume metadata (%s); resetting state.", exc)
                self.received_chunks.clear()

        if not self.is_folder:
            if not os.path.exists(self.part_path):
                self.received_chunks.clear()
                self._open_restricted_file(self.part_path)
            else:
                part_len = os.path.getsize(self.part_path)
                valid = set()
                for cid in self.received_chunks:
                    end_offset = min(self.file_size, (cid + 1) * CHUNK_SIZE)
                    if part_len >= end_offset:
                        valid.add(cid)
                self.received_chunks = valid

        self._open_restricted_file(self.digests_path, target_size=len(self._digests))

    @property
    def already_received_bytes(self) -> int:
        with self._lock:
            total = 0
            for cid in self.received_chunks:
                if cid == self.total_chunks - 1:
                    total += self.file_size - (cid * CHUNK_SIZE)
                else:
                    total += CHUNK_SIZE
            return total

    def encode_bitfield_b64(self) -> str:
        with self._lock:
            return base64.b64encode(pack_bitfield(self.received_chunks, self.total_chunks)).decode("ascii")

    @staticmethod
    def decode_bitfield_b64(b64_str: str, total_chunks: int) -> set[int]:
        raw = base64.b64decode(b64_str)
        return unpack_bitfield(raw, total_chunks)

    def record_chunk_digest(self, chunk_id: int, digest: bytes):
        if len(digest) != CHUNK_DIGEST_SIZE:
            return
        with self._lock:
            start = chunk_id * CHUNK_DIGEST_SIZE
            self._digests[start : start + CHUNK_DIGEST_SIZE] = digest

    def get_chunk_digest(self, chunk_id: int) -> bytes:
        with self._lock:
            start = chunk_id * CHUNK_DIGEST_SIZE
            return bytes(self._digests[start : start + CHUNK_DIGEST_SIZE])

    def get_all_digests_concat(self) -> bytes:
        with self._lock:
            return bytes(self._digests)

    def mark_received(
        self,
        chunk_id: int,
        digest: bytes | None = None,
        chunk_digest: bytes | None = None,
        file_handle=None,
        sync_callback=None,
    ):
        actual_digest = digest if digest is not None else chunk_digest
        with self._lock:
            if actual_digest is not None and len(actual_digest) == CHUNK_DIGEST_SIZE:
                start = chunk_id * CHUNK_DIGEST_SIZE
                self._digests[start : start + CHUNK_DIGEST_SIZE] = actual_digest
            self.received_chunks.add(chunk_id)
            self._chunks_since_save += 1
            now = time.monotonic()
            should_checkpoint = (
                self._chunks_since_save >= self.CHECKPOINT_CHUNK_INTERVAL
                or (now - self._last_save_time) >= self.CHECKPOINT_TIME_INTERVAL
                or len(self.received_chunks) == self.total_chunks
            )
            if should_checkpoint:
                self._save_state_unlocked(file_handle=file_handle, sync_callback=sync_callback)

    def save_state(self, file_handle=None, sync_callback=None):
        with self._lock:
            self._save_state_unlocked(file_handle=file_handle, sync_callback=sync_callback)

    def _save_state_unlocked(self, file_handle=None, sync_callback=None):
        if file_handle is not None:
            try:
                file_handle.flush()
                os.fsync(file_handle.fileno())
            except OSError as exc:
                logger.debug("fsync on part handle skipped: %s", exc)
        if sync_callback is not None:
            try:
                sync_callback()
            except Exception as exc:
                logger.debug("sync_callback error ignored: %s", exc)

        if os.path.exists(self.digests_path):
            try:
                with open(self.digests_path, "r+b") as df:
                    df.seek(0)
                    df.write(self._digests)
                    df.flush()
                    os.fsync(df.fileno())
            except OSError as exc:
                logger.debug("digests sidecar write error: %s", exc)

        bf_bytes = pack_bitfield(self.received_chunks, self.total_chunks)
        payload = {
            "file_size": self.file_size,
            "total_chunks": self.total_chunks,
            "root_blake2b": self.expected_root_blake2b,
            "bitfield": base64.b64encode(bf_bytes).decode("ascii"),
        }
        if self.total_chunks <= 1024:
            payload["received_chunks"] = sorted(self.received_chunks)
        raw_bytes = json.dumps(payload).encode("utf-8")
        fd, tmp_meta = tempfile.mkstemp(dir=self.save_dir, prefix=".meta_", suffix=".tmp")
        try:
            with os.fdopen(fd, "wb") as mf:
                mf.write(raw_bytes)
                mf.flush()
                os.fsync(mf.fileno())
            try:
                os.chmod(tmp_meta, 0o600)
            except OSError as exc:
                logger.debug("chmod on tmp_meta skipped: %s", exc)
            for attempt in range(5):
                try:
                    os.replace(tmp_meta, self.meta_path)
                    break
                except PermissionError:
                    if attempt == 4:
                        raise
                    time.sleep(0.05 * (attempt + 1))
        finally:
            if os.path.exists(tmp_meta):
                try:
                    os.remove(tmp_meta)
                except OSError as exc:
                    logger.debug("remove tmp_meta skipped: %s", exc)

        self._chunks_since_save = 0
        self._last_save_time = time.monotonic()

    def cleanup(self):
        with self._lock:
            for p in (self.meta_path, self.digests_path):
                if os.path.exists(p):
                    try:
                        os.remove(p)
                    except OSError as exc:
                        logger.debug("cleanup remove %s skipped: %s", p, exc)

    def clear_chunk(self, chunk_id: int):
        """Clear a single corrupted persisted chunk bit and zero its 32-byte digest slot."""
        with self._lock:
            self.received_chunks.discard(chunk_id)
            if 0 <= chunk_id < self.total_chunks:
                start = chunk_id * CHUNK_DIGEST_SIZE
                self._digests[start : start + CHUNK_DIGEST_SIZE] = b"\x00" * CHUNK_DIGEST_SIZE

    def purge_corrupted(self):
        with self._lock:
            self.received_chunks.clear()
            self._digests = bytearray(self.total_chunks * CHUNK_DIGEST_SIZE)
            for p in (self.part_path, self.meta_path, self.digests_path):
                if os.path.exists(p):
                    try:
                        os.remove(p)
                    except OSError as exc:
                        logger.debug("purge remove %s skipped: %s", p, exc)