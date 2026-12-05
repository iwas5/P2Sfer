"""Asyncio framing, Protocol v2 pipelined transfer, active-session registry, zero-loss resume, and Step 2 Encrypted Chat."""

import os
import sys
import time
import json
import base64
import threading
import socket
import struct
import secrets
import asyncio
import bisect
import logging
import weakref
from concurrent.futures import ThreadPoolExecutor
from tqdm import tqdm
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import (
    PROTO_VERSION,
    CHUNK_SIZE,
    CHUNK_DIGEST_SIZE,
    MAX_FILE_SIZE,
    MAX_HANDSHAKE_SIZE,
    MAX_MANIFEST_BATCH_BYTES,
    MAX_ENCRYPTED_CHUNK_SIZE,
    MAX_MANIFEST_FILES,
    MAX_MANIFEST_DEPTH,
    MAX_MANIFEST_PATH_LEN,
    PIPELINE_WORKERS,
    PIPELINE_QUEUE_DEPTH,
    SOCKET_BUFFER_SIZE,
    SOCKET_TIMEOUT,
    SAS_PROMPT_TIMEOUT,
    MAX_CONCURRENT_HANDSHAKES,
    PKT_CONTROL,
    PKT_CHUNK,
    PKT_EOF,
    PKT_MANIFEST,
    CHUNK_SEQ_OFFSET,
    EOF_SEQ_OFFSET,
    MANIFEST_SEQ_OFFSET,
    FRAME_HEADER_FORMAT,
    FRAME_HEADER_SIZE,
)
from .security import (
    create_pake_session,
    finalize_pake_session,
    build_deterministic_nonce,
    build_aad,
    strict_sanitize_filename,
    sanitize_component,
    sanitize_manifest_relpath,
    validate_disk_and_bounds,
    RateLimiter,
    TOFUManager,
)
from .chunker import (
    should_compress,
    compute_chunk_digest,
    compute_root_blake2b,
    compute_file_blake2b,
    ChunkCryptoProcessor,
    ResumeTracker,
)
from .chat import (
    CHAT_PACKET_TYPES,
    CHAT_SEQ_OFFSET,
    ChatSession,
    MAX_CHAT,
    MSG_CHAT,
    MSG_PING,
    MSG_PONG,
    PING_INTERVAL_SECONDS,
    PING_SEQ_OFFSET,
    pack_encrypted_chat_frame,
    unpack_encrypted_chat_frame,
)

logger = logging.getLogger(__name__)

# Global concurrency & active part-path session registry (Fixes #2 and #9)
_LOOP_HANDSHAKE_SEMAPHORES: weakref.WeakKeyDictionary[
    asyncio.AbstractEventLoop, asyncio.Semaphore
] = weakref.WeakKeyDictionary()
_ACTIVE_PART_SESSIONS: dict[str, tuple[asyncio.Task, asyncio.Event]] = {}
_LOOP_PART_LOCKS: weakref.WeakKeyDictionary[
    asyncio.AbstractEventLoop, asyncio.Lock
] = weakref.WeakKeyDictionary()
_COMPLETED_TRANSFERS: dict[tuple[str, int, str], str] = {}
_DEFAULT_RATE_LIMITER = RateLimiter()


def _get_handshake_semaphore() -> asyncio.Semaphore:
    loop = asyncio.get_running_loop()
    sem = _LOOP_HANDSHAKE_SEMAPHORES.get(loop)
    if sem is None:
        sem = asyncio.Semaphore(MAX_CONCURRENT_HANDSHAKES)
        _LOOP_HANDSHAKE_SEMAPHORES[loop] = sem
    return sem


def _get_active_part_lock() -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    lock = _LOOP_PART_LOCKS.get(loop)
    if lock is None:
        lock = asyncio.Lock()
        _LOOP_PART_LOCKS[loop] = lock
    return lock


JUNK_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", ".idea", ".vscode"}
JUNK_FILES = {".ds_store", "thumbs.db", "desktop.ini"}

# Step 5A (opt-in 1-to-1 delta sync). Defined here so config.py stays untouched.
# DELTA_SEQ_OFFSET must never overlap MANIFEST_SEQ_OFFSET (nonce = salt + seq, type is only in AAD).
DELTA_SEQ_OFFSET = 20_000_000
DELTA_DIGESTS_PER_BATCH = 1024  # 32 KiB raw -> ~43.7 KB base64 JSON, under the 48 KiB batch budget
DELTA_WAIT_TIMEOUT = 600.0


def _hash_file_chunks(filepath: str, total_chunks: int, cancel_event=None) -> list[bytes]:
    """Delta mode: digest every chunk of a single file in parallel (same digest as the chunk pipeline)."""

    def _one(cid: int) -> bytes:
        if cancel_event is not None and cancel_event.is_set():
            raise RuntimeError("Transfer cancelled by user.")
        with open(filepath, "rb") as f:
            f.seek(cid * CHUNK_SIZE)
            return compute_chunk_digest(cid, f.read(CHUNK_SIZE))

    with ThreadPoolExecutor(max_workers=PIPELINE_WORKERS) as pool:
        return list(pool.map(_one, range(total_chunks)))


def _replace_with_retry(src: str, dst: str, attempts: int = 5):
    """os.replace with Windows sharing-violation retries (AV scanners / open handles)."""
    for attempt in range(attempts):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if attempt == attempts - 1:
                raise
            time.sleep(0.05 * (attempt + 1))


def _seed_part_from_existing(
    old_path: str,
    tracker,
    sender_digests: list[bytes],
    file_size: int,
    total_chunks: int,
    cancel: threading.Event,
) -> int:
    """
    Copy every chunk of `old_path` whose locally computed digest equals the sender's digest into
    tracker.part_path and mark it received. Receiver-computed digests are what get recorded, so the
    final root check still covers the seeded bytes. Returns the number of chunks seeded.
    """
    seeded = 0
    try:
        with open(old_path, "rb") as src, open(tracker.part_path, "r+b") as dst:
            for cid in range(total_chunks):
                if cancel.is_set():
                    break
                exp_len = (
                    CHUNK_SIZE if cid < total_chunks - 1 else file_size - cid * CHUNK_SIZE
                )
                src.seek(cid * CHUNK_SIZE)
                data = src.read(exp_len)
                if len(data) != exp_len:
                    break  # existing file is shorter: no later chunk can match
                d_i = compute_chunk_digest(cid, data)
                if d_i != sender_digests[cid]:
                    continue
                dst.seek(cid * CHUNK_SIZE)
                dst.write(data)
                tracker.mark_received(cid, digest=d_i, file_handle=dst)
                seeded += 1
            dst.flush()
            try:
                os.fsync(dst.fileno())
            except OSError:
                pass
    except OSError as exc:
        logger.warning("Delta seeding stopped early (%s); continuing with %d seeded chunks.", exc, seeded)
    finally:
        if seeded:
            tracker.save_state()
    return seeded


def _format_exc(exc: BaseException) -> str:
    msg = str(exc).strip()
    return f"{type(exc).__name__}: {msg}" if msg else repr(exc)


def _consume_future_quietly(fut: asyncio.Future):
    try:
        if not fut.cancelled():
            _ = fut.exception()
    except Exception as exc:
        logger.debug("Ignored in-flight future exception: %s", exc)


async def _put_or_check_writer(
    write_queue: asyncio.Queue,
    writer_task: asyncio.Task,
    item: tuple,
):
    """
    Fix #1: Race write_queue.put(item) against writer_task so a dead _writer_worker
    (disk full, permission error, bad filename) immediately surfaces its exception
    instead of deadlocking when write_queue fills up.
    """
    if writer_task.done():
        writer_task.result()
    put_task = asyncio.create_task(write_queue.put(item))
    done, _ = await asyncio.wait(
        {put_task, writer_task},
        return_when=asyncio.FIRST_COMPLETED,
    )
    if writer_task in done:
        if not put_task.done():
            put_task.cancel()
            try:
                await put_task
            except asyncio.CancelledError:
                pass
        writer_task.result()
    else:
        await put_task


async def _get_or_check_producer(queue: asyncio.Queue, producer_task: asyncio.Task):
    """Mirror of _put_or_check_writer: surface a dead producer instead of waiting forever."""
    get_task = asyncio.ensure_future(queue.get())
    try:
        await asyncio.wait({get_task, producer_task}, return_when=asyncio.FIRST_COMPLETED)
        if get_task.done():
            return get_task.result()
        producer_task.result()  # producer ended first: re-raise its exception
        return await get_task  # ended cleanly: the None sentinel is already queued
    finally:
        if not get_task.done():
            get_task.cancel()


async def _claim_part_session(part_key: str) -> asyncio.Event:
    """
    Fix #2: Cancel any stale receiver handler still holding the same .part path
    after a network drop and wait for it to release its file handles before proceeding.
    """
    current_task = asyncio.current_task()
    done_ev = asyncio.Event()
    old_entry = None
    async with _get_active_part_lock():
        old_entry = _ACTIVE_PART_SESSIONS.get(part_key)
        _ACTIVE_PART_SESSIONS[part_key] = (current_task, done_ev)

    if old_entry is not None:
        old_task, old_done = old_entry
        if old_task is not None and old_task is not current_task and not old_task.done():
            old_task.cancel()
            try:
                await asyncio.wait_for(old_done.wait(), timeout=5.0)
            except asyncio.TimeoutError:
                logger.warning("Timed out waiting for stale session on %s to close.", part_key)
    return done_ev


async def _release_part_session(part_key: str | None, done_ev: asyncio.Event | None):
    if done_ev is not None:
        done_ev.set()
    if part_key is not None:
        current_task = asyncio.current_task()
        async with _get_active_part_lock():
            existing = _ACTIVE_PART_SESSIONS.get(part_key)
            if existing is not None and existing[0] is current_task:
                _ACTIVE_PART_SESSIONS.pop(part_key, None)


def _tofu_transcript(role: bytes, session_id: bytes, keys: dict) -> bytes:
    """Build cryptographic channel-bound transcript for Ed25519 identity signatures."""
    return b"p2p-lan/tofu/v2|" + role + b"|" + session_id + b"|" + keys["tofu_binding"]


def _configure_socket(writer: asyncio.StreamWriter):
    """Apply TCP_NODELAY, SO_KEEPALIVE (Fix #2), and 8MB socket buffers."""
    sock = writer.get_extra_info("socket")
    if sock is None:
        return
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if hasattr(socket, "SIO_KEEPALIVE_VALS") and hasattr(sock, "ioctl"):
            sock.ioctl(socket.SIO_KEEPALIVE_VALS, (1, 10_000, 3_000))
    except OSError:
        pass
    for opt in (socket.SO_SNDBUF, socket.SO_RCVBUF):
        try:
            sock.setsockopt(socket.SOL_SOCKET, opt, SOCKET_BUFFER_SIZE)
        except OSError:
            pass


def _should_ignore_entry(name: str, is_dir: bool, ignore_junk: bool = True) -> bool:
    lower = name.lower()
    if not is_dir and (
        lower.endswith(".part")
        or lower.endswith(".part.meta")
        or lower.endswith(".part.digests")
    ):
        return True
    if not ignore_junk:
        return False
    if is_dir:
        return lower in JUNK_DIRS
    return lower in JUNK_FILES


class VirtualFolderStream:
    """
    Maps a directory tree onto a virtual contiguous byte stream without creating
    temporary archives on disk. Validates all manifest paths upfront and creates
    target files lazily on write.
    """

    def __init__(
        self,
        root_dir: str,
        manifest: list[dict] | None = None,
        mode: str = "r",
        ignore_junk: bool = True,
    ):
        self.root_dir = os.path.abspath(root_dir)
        self.mode = mode
        self.ignore_junk = ignore_junk
        self.manifest: list[dict] = []
        self.offsets: list[int] = []
        self.entries: list[tuple[str, int]] = []
        self._dirty_files: set[str] = set()
        self._created_empty = False
        self.total_size = 0

        if manifest is not None:
            self._init_from_manifest(manifest)
        else:
            self._scan_directory()

    def _scan_directory(self):
        manifest = []
        seen_safe_paths: set[str] = set()
        for dirpath, dirs, filenames in os.walk(self.root_dir):
            dirs[:] = sorted(
                d for d in dirs if not _should_ignore_entry(d, is_dir=True, ignore_junk=self.ignore_junk)
            )
            filenames.sort()
            for fname in filenames:
                if _should_ignore_entry(fname, is_dir=False, ignore_junk=self.ignore_junk):
                    continue
                full = os.path.join(dirpath, fname)
                if os.path.islink(full) or not os.path.isfile(full):
                    continue
                rel = os.path.relpath(full, self.root_dir).replace("\\", "/")
                parts = [p for p in rel.split("/") if p]
                if len(parts) > MAX_MANIFEST_DEPTH or len(rel) > MAX_MANIFEST_PATH_LEN:
                    logger.warning("Skipping path exceeding depth/length limits: %s", rel)
                    continue
                try:
                    safe_rel = sanitize_manifest_relpath(rel)
                except ValueError as exc:
                    logger.warning("Skipping invalid path '%s': %s", rel, exc)
                    continue
                if safe_rel in seen_safe_paths:
                    logger.warning("Skipping colliding sanitized path '%s' (from '%s')", safe_rel, rel)
                    continue
                seen_safe_paths.add(safe_rel)
                manifest.append({"path": safe_rel, "size": os.path.getsize(full), "_abs": full})
                if len(manifest) > MAX_MANIFEST_FILES:
                    raise ValueError(f"Folder exceeds maximum file count ({MAX_MANIFEST_FILES}).")

        manifest.sort(key=lambda x: x["path"])
        curr = 0
        for item in manifest:
            sz = int(item["size"])
            self.offsets.append(curr)
            self.entries.append((item["_abs"], sz))
            self.manifest.append({"path": item["path"], "size": sz})
            curr += sz
        self.total_size = curr

    def _init_from_manifest(self, manifest: list[dict]):
        if not isinstance(manifest, list) or len(manifest) > MAX_MANIFEST_FILES:
            raise ValueError(f"Invalid or oversized folder manifest (max {MAX_MANIFEST_FILES}).")
        seen_paths: set[str] = set()
        curr = 0
        for item in manifest:
            rel_path = sanitize_manifest_relpath(item["path"], save_dir=self.root_dir)
            if rel_path in seen_paths:
                raise ValueError(f"Security Alert: Duplicate path in folder manifest: {rel_path}")
            seen_paths.add(rel_path)
            size = int(item["size"])
            if size < 0:
                raise ValueError("Negative file size in folder manifest.")
            full_path = os.path.abspath(os.path.join(self.root_dir, *rel_path.split("/")))
            if not full_path.startswith(self.root_dir + os.sep) and full_path != self.root_dir:
                raise ValueError(f"Security Alert: Manifest path escapes root directory: {rel_path}")
            self.offsets.append(curr)
            self.entries.append((full_path, size))
            self.manifest.append({"path": rel_path, "size": size})
            curr += size
        self.total_size = curr

    @classmethod
    def from_directory(cls, folder_path: str, ignore_junk: bool = True) -> "VirtualFolderStream":
        return cls(folder_path, manifest=None, mode="r", ignore_junk=ignore_junk)

    def finalize_empty_files(self):
        if self.mode != "w" or self._created_empty:
            return
        os.makedirs(self.root_dir, exist_ok=True)
        for full_path, size in self.entries:
            if size == 0:
                os.makedirs(os.path.dirname(full_path), exist_ok=True)
                if not os.path.exists(full_path):
                    fd = os.open(full_path, os.O_CREAT | os.O_WRONLY, 0o600)
                    os.close(fd)
        self._created_empty = True

    def fsync_dirty_files(self):
        while self._dirty_files:
            path = self._dirty_files.pop()
            if os.path.exists(path):
                try:
                    with open(path, "r+b") as f:
                        f.flush()
                        os.fsync(f.fileno())
                except OSError:
                    pass

    def read_chunk(self, chunk_id: int) -> bytes:
        start = chunk_id * CHUNK_SIZE
        if start >= self.total_size:
            return b""
        remaining = min(CHUNK_SIZE, self.total_size - start)
        out = bytearray()
        idx = bisect.bisect_right(self.offsets, start) - 1
        while remaining > 0 and idx < len(self.entries):
            full_path, fsize = self.entries[idx]
            file_start = self.offsets[idx]
            if fsize == 0:
                idx += 1
                continue
            rel_offset = max(0, start - file_start)
            to_read = min(remaining, fsize - rel_offset)
            if to_read > 0:
                with open(full_path, "rb") as f:
                    f.seek(rel_offset)
                    data = f.read(to_read)
                if len(data) != to_read:
                    raise RuntimeError(f"Source file truncated during transfer: {full_path}")
                out.extend(data)
                remaining -= len(data)
                start += len(data)
            idx += 1
        return bytes(out)

    def write_chunk(self, chunk_id: int, data: bytes):
        start = chunk_id * CHUNK_SIZE
        remaining = len(data)
        view = memoryview(data)
        pos = 0
        idx = bisect.bisect_right(self.offsets, start) - 1
        while remaining > 0 and idx < len(self.entries):
            full_path, fsize = self.entries[idx]
            file_start = self.offsets[idx]
            if fsize == 0:
                idx += 1
                continue
            rel_offset = max(0, start - file_start)
            to_write = min(remaining, fsize - rel_offset)
            if to_write > 0:
                os.makedirs(os.path.dirname(full_path), exist_ok=True)
                if os.path.islink(full_path):
                    raise ValueError(f"Security Alert: Refusing to write through symlink: {full_path}")
                if not os.path.exists(full_path):
                    fd = os.open(full_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_BINARY", 0), 0o600)
                    os.close(fd)
                with open(full_path, "r+b") as f:
                    f.seek(rel_offset)
                    f.write(view[pos : pos + to_write])
                self._dirty_files.add(full_path)
                remaining -= to_write
                start += to_write
                pos += to_write
            idx += 1


def batch_manifest_by_bytes(
    manifest: list[dict],
    max_batch_bytes: int = MAX_MANIFEST_BATCH_BYTES,
) -> list[list[dict]]:
    """Pack manifest entries into batches whose serialized JSON size never exceeds max_batch_bytes."""
    if not manifest:
        return []
    batches: list[list[dict]] = []
    current_batch: list[dict] = []
    current_bytes = 20  # JSON wrapper overhead
    for entry in manifest:
        entry_bytes = len(json.dumps(entry).encode("utf-8")) + 2
        if current_batch and (current_bytes + entry_bytes > max_batch_bytes):
            batches.append(current_batch)
            current_batch = [entry]
            current_bytes = 20 + entry_bytes
        else:
            current_batch.append(entry)
            current_bytes += entry_bytes
    if current_batch:
        batches.append(current_batch)
    return batches


async def _send_raw_handshake(writer: asyncio.StreamWriter, payload: bytes):
    writer.write(struct.pack("!I", len(payload)) + payload)
    await asyncio.wait_for(writer.drain(), timeout=SOCKET_TIMEOUT)


async def _recv_raw_handshake(reader: asyncio.StreamReader) -> bytes:
    raw_len = await asyncio.wait_for(reader.readexactly(4), timeout=SOCKET_TIMEOUT)
    msg_len = struct.unpack("!I", raw_len)[0]
    if msg_len == 0 or msg_len > MAX_HANDSHAKE_SIZE:
        raise ValueError(f"Security Alert: Handshake frame size ({msg_len} B) out of bounds.")
    return await asyncio.wait_for(reader.readexactly(msg_len), timeout=SOCKET_TIMEOUT)


async def _send_encrypted_control(
    writer: asyncio.StreamWriter,
    aesgcm: AESGCM,
    salt_4b: bytes,
    session_id: bytes,
    seq_num: int,
    data_dict: dict,
    pkt_type: int = PKT_CONTROL,
    write_lock: asyncio.Lock | None = None,
):
    plaintext = json.dumps(data_dict).encode("utf-8")
    if len(plaintext) > MAX_HANDSHAKE_SIZE:
        raise ValueError(f"Control frame plaintext ({len(plaintext)} B) exceeds MAX_HANDSHAKE_SIZE.")
    nonce = build_deterministic_nonce(salt_4b, seq_num)
    aad = build_aad(session_id, pkt_type, seq_num, False)
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad)
    header = struct.pack(FRAME_HEADER_FORMAT, pkt_type, seq_num, False, len(ciphertext))
    frame = header + ciphertext
    if write_lock is not None:
        async with write_lock:
            writer.write(frame)
            await asyncio.wait_for(writer.drain(), timeout=SOCKET_TIMEOUT)
    else:
        writer.write(frame)
        await asyncio.wait_for(writer.drain(), timeout=SOCKET_TIMEOUT)


async def _recv_encrypted_control(
    reader: asyncio.StreamReader,
    aesgcm: AESGCM,
    salt_4b: bytes,
    session_id: bytes,
    expected_seq: int,
    expected_type: int = PKT_CONTROL,
    timeout: float = SOCKET_TIMEOUT,
    chat_session: ChatSession | None = None,
) -> dict:
    """Read expected control frame while transparently handling interleaved chat/ping/pong frames."""
    while True:
        header_bytes = await asyncio.wait_for(reader.readexactly(FRAME_HEADER_SIZE), timeout=timeout)
        pkt_type, seq_num, is_comp, payload_len = struct.unpack(FRAME_HEADER_FORMAT, header_bytes)

        if pkt_type in CHAT_PACKET_TYPES:
            if payload_len < 16 or payload_len > MAX_CHAT + 16:
                raise ValueError(f"Security Alert: Chat frame length ({payload_len} B) out of bounds.")
            ciphertext = await asyncio.wait_for(reader.readexactly(payload_len), timeout=timeout)
            plain = unpack_encrypted_chat_frame(
                aesgcm, salt_4b, session_id, pkt_type, seq_num, is_comp, ciphertext
            )
            if chat_session is not None:
                await chat_session.handle(pkt_type, plain, seq_id=seq_num)
            continue

        if pkt_type != expected_type or seq_num != expected_seq:
            raise ValueError("Security Alert: Unexpected control packet type or sequence number.")
        if payload_len == 0 or payload_len > MAX_HANDSHAKE_SIZE + 16:
            raise ValueError(f"Security Alert: Control payload length ({payload_len} B) out of bounds.")
        ciphertext = await asyncio.wait_for(reader.readexactly(payload_len), timeout=timeout)
        nonce = build_deterministic_nonce(salt_4b, seq_num)
        aad = build_aad(session_id, pkt_type, seq_num, is_comp)
        plaintext = aesgcm.decrypt(nonce, ciphertext, aad)
        return json.loads(plaintext.decode("utf-8"))


async def _prompt_sas_default(sas_pin: str, role_label: str) -> bool:
    try:
        ans = await asyncio.to_thread(
            input, f"Does the {role_label} display the exact same 6-digit SAS [{sas_pin}]? [y/N]: "
        )
        return ans.strip().lower() == "y"
    except (KeyboardInterrupt, EOFError):
        return False


async def _run_chat_only_loop(
    reader: asyncio.StreamReader,
    rx_gcm: AESGCM,
    rx_salt: bytes,
    session_id: bytes,
    chat_session: ChatSession,
    stop_event: asyncio.Event | None = None,
):
    """Keep connection open for live encrypted chat and RTT pings until cancelled or peer closes."""
    ping_task = asyncio.create_task(chat_session.ping_loop())
    try:
        while stop_event is None or not stop_event.is_set():
            try:
                header_bytes = await asyncio.wait_for(
                    reader.readexactly(FRAME_HEADER_SIZE), timeout=1.0
                )
            except asyncio.TimeoutError:
                continue
            except (asyncio.IncompleteReadError, EOFError, ConnectionResetError):
                break

            pkt_type, seq_num, is_comp, payload_len = struct.unpack(
                FRAME_HEADER_FORMAT, header_bytes
            )
            if pkt_type not in CHAT_PACKET_TYPES:
                raise ValueError(f"Unexpected packet type in chat session: {pkt_type}")
            if payload_len < 16 or payload_len > MAX_CHAT + 16:
                raise ValueError(f"Security Alert: Chat payload size ({payload_len} B) out of bounds.")
            ciphertext = await asyncio.wait_for(
                reader.readexactly(payload_len), timeout=SOCKET_TIMEOUT
            )
            plain = unpack_encrypted_chat_frame(
                rx_gcm, rx_salt, session_id, pkt_type, seq_num, is_comp, ciphertext
            )
            await chat_session.handle(pkt_type, plain, seq_id=seq_num)
    finally:
        ping_task.cancel()
        await asyncio.gather(ping_task, return_exceptions=True)


async def send_file_session(
    host: str,
    port: int,
    filepath: str | None,
    pairing_code: str,
    auto_confirm_sas: bool = False,
    sas_callback=None,
    progress_callback=None,
    cancel_event: asyncio.Event | None = None,
    ignore_junk: bool = True,
    delta: bool = False,
    stream: tuple[asyncio.StreamReader, asyncio.StreamWriter] | None = None,
    path_label: str = "LAN",
    on_chat_message=None,
    on_chat_status=None,
    on_chat_ready=None,
    keep_chat_alive: bool = False,
):
    """
    Connect to receiver, execute SPAKE2 + mandatory Ed25519 TOFU handshake, and stream chunks
    (or run an interactive encrypted Chat + RTT session if `filepath` is empty/None).
    If `stream` is given (e.g. a paired WAN relay stream), it is used instead of dialing host:port.
    """
    chat_only = not filepath or not str(filepath).strip()
    enable_live_chat = bool(
        chat_only or keep_chat_alive or on_chat_message or on_chat_status or on_chat_ready
    )
    clean_path = ""
    is_folder = False
    folder_stream = None
    manifest = None
    initial_stat = None
    filename = "__CHAT_ONLY__"
    file_size = 0
    compress_flag = False

    if not chat_only:
        clean_path = os.path.normpath(str(filepath).strip().strip('"').strip("'"))
        if not os.path.exists(clean_path):
            raise FileNotFoundError(f"File or directory not found: {clean_path}")

        is_folder = os.path.isdir(clean_path)
        if is_folder:
            filename = os.path.basename(os.path.abspath(clean_path))
            folder_stream = await asyncio.to_thread(
                VirtualFolderStream.from_directory, clean_path, ignore_junk
            )
            file_size = folder_stream.total_size
            manifest = folder_stream.manifest
            compress_flag = True
        elif os.path.isfile(clean_path):
            initial_stat = os.stat(clean_path)
            file_size = initial_stat.st_size
            filename = os.path.basename(clean_path)
            with open(clean_path, "rb") as pf:
                probe = pf.read(65536)
            compress_flag = should_compress(clean_path, probe)
        else:
            raise ValueError(f"Unsupported path type: {clean_path}")

        if file_size <= 0 and not (is_folder and manifest is not None):
            raise ValueError(f"Cannot send '{filename}': total size is 0 bytes.")

    total_chunks = (file_size + CHUNK_SIZE - 1) // CHUNK_SIZE if file_size > 0 else 0
    tofu = TOFUManager()

    if stream is not None:
        reader, writer = stream
    else:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=SOCKET_TIMEOUT
        )
    _configure_socket(writer)

    write_lock = asyncio.Lock()
    chat_seq_lock = asyncio.Lock()
    chat_outbox: asyncio.Queue[bytes] = asyncio.Queue()
    streaming_active = False

    try:
        # Phase 1: Versioned SPAKE2 Exchange
        session_id = secrets.token_bytes(16)
        async with _get_handshake_semaphore():
            spake, outbound_msg = await asyncio.to_thread(create_pake_session, pairing_code)
        await _send_raw_handshake(writer, bytes([PROTO_VERSION]) + session_id + outbound_msg)

        peer_msg = await _recv_raw_handshake(reader)
        if peer_msg.startswith(b"UNSUPPORTED_VERSION"):
            raise RuntimeError(peer_msg.decode("utf-8", errors="replace"))
        async with _get_handshake_semaphore():
            keys = await asyncio.to_thread(
                finalize_pake_session, spake, peer_msg, session_id, PROTO_VERSION
            )

        s2r_gcm = AESGCM(keys["s2r_key"])
        r2s_gcm = AESGCM(keys["r2s_key"])

        # Phase 2: Mutual Key Confirmation + Mandatory Ed25519 TOFU Identity
        pub_hex = tofu.get_public_bytes().hex()
        sig_hex = tofu.sign(_tofu_transcript(b"SENDER_OK", session_id, keys)).hex()
        await _send_encrypted_control(
            writer,
            s2r_gcm,
            keys["s2r_salt"],
            session_id,
            1,
            {
                "verify": "SENDER_OK",
                "proto_ver": PROTO_VERSION,
                "pub_key": pub_hex,
                "sig": sig_hex,
                "path_label": path_label,
            },
            write_lock=write_lock,
        )
        try:
            confirm = await _recv_encrypted_control(
                reader, r2s_gcm, keys["r2s_salt"], session_id, 1
            )
        except Exception as exc:
            raise PermissionError(
                "Handshake rejected by receiver (incorrect pairing code or active MitM)."
            ) from exc

        if confirm.get("verify") != "RECEIVER_OK":
            raise PermissionError("Receiver key confirmation failed.")

        peer_pub_hex = confirm.get("pub_key")
        peer_sig_hex = confirm.get("sig")
        if not peer_pub_hex or not peer_sig_hex:
            raise PermissionError("Security Alert: Receiver omitted mandatory Ed25519 identity.")

        expected_rx_transcript = _tofu_transcript(b"RECEIVER_OK", session_id, keys)
        if not tofu.verify_signature(peer_pub_hex, peer_sig_hex, expected_rx_transcript):
            raise PermissionError("Security Alert: Receiver Ed25519 signature verification failed!")

        trust_status, peer_id = tofu.check_peer_trust(peer_pub_hex)
        if trust_status == "CONFLICT":
            raise PermissionError(
                f"TOFU Security Alert: Receiver {peer_id} key conflicts with trusted_peers.json!"
            )
        peer_trusted = trust_status == "TRUSTED"

        print(f"\n[Security] Short Authentication String (SAS): [{keys['sas_pin']}]")
        if not auto_confirm_sas and not peer_trusted:
            if sas_callback is not None:
                approved = await sas_callback(keys["sas_pin"], peer_id)
            else:
                approved = await _prompt_sas_default(keys["sas_pin"], "receiver")
            if not approved:
                raise PermissionError("Transfer aborted by user (SAS mismatch).")
        elif peer_trusted:
            print(f"[Security] Peer {peer_id} verified via Ed25519 TOFU.")

        if not peer_trusted:
            tofu.save_trusted_peer(peer_id, peer_pub_hex)

        async def _send_chat_frame(msg_type: int, payload: bytes):
            async with chat_seq_lock:
                seq_num = chat_session.next_tx_seq(msg_type)
                frame = pack_encrypted_chat_frame(
                    s2r_gcm, keys["s2r_salt"], session_id, msg_type, seq_num, payload
                )
                if streaming_active:
                    await chat_outbox.put(frame)
                    return
                async with write_lock:
                    writer.write(frame)
                    await asyncio.wait_for(writer.drain(), timeout=SOCKET_TIMEOUT)

        chat_session = ChatSession(
            send_frame=_send_chat_frame,
            path_label=path_label,
            on_message=on_chat_message,
            on_status=on_chat_status,
        )
        if on_chat_ready is not None:
            on_chat_ready(chat_session)

        if chat_only:
            await _send_encrypted_control(
                writer,
                s2r_gcm,
                keys["s2r_salt"],
                session_id,
                2,
                {
                    "filename": "__CHAT_ONLY__",
                    "file_size": 0,
                    "total_chunks": 0,
                    "is_folder": False,
                    "chat_only": True,
                },
                write_lock=write_lock,
            )
            await _run_chat_only_loop(
                reader, r2s_gcm, keys["r2s_salt"], session_id, chat_session, cancel_event
            )
            return

        # Send a single initial RTT probe before file streaming when UI chat/status is enabled
        if enable_live_chat:
            chat_session._ping_sent[1] = time.perf_counter()
            await chat_session.send_frame(MSG_PING, (1).to_bytes(4, "big"))

        # Phase 3: Encrypted Metadata, Byte-Batched Manifest & Resume Bitfield
        manifest_batches = batch_manifest_by_bytes(manifest) if is_folder and manifest else []
        meta_payload = {
            "filename": filename,
            "file_size": file_size,
            "total_chunks": total_chunks,
            "is_folder": is_folder,
            "manifest_batches": len(manifest_batches),
        }

        delta_digests: list[bytes] | None = None
        delta_frames: list[str] = []
        if delta and not is_folder and confirm.get("delta"):
            delta_digests = await asyncio.to_thread(
                _hash_file_chunks, clean_path, total_chunks, cancel_event
            )
            for i in range(0, total_chunks, DELTA_DIGESTS_PER_BATCH):
                delta_frames.append(
                    base64.b64encode(
                        b"".join(delta_digests[i : i + DELTA_DIGESTS_PER_BATCH])
                    ).decode("ascii")
                )
            meta_payload["delta_batches"] = len(delta_frames)
            meta_payload["root_blake2b"] = compute_root_blake2b(delta_digests, total_chunks)
        elif delta and not is_folder:
            print("[Sender] Receiver did not advertise delta sync; sending normally.")

        await _send_encrypted_control(
            writer, s2r_gcm, keys["s2r_salt"], session_id, 2, meta_payload, write_lock=write_lock
        )
        for idx, batch in enumerate(manifest_batches):
            await _send_encrypted_control(
                writer,
                s2r_gcm,
                keys["s2r_salt"],
                session_id,
                MANIFEST_SEQ_OFFSET + idx,
                {"batch": batch},
                pkt_type=PKT_MANIFEST,
                write_lock=write_lock,
            )
        for idx, b64_digests in enumerate(delta_frames):
            await _send_encrypted_control(
                writer,
                s2r_gcm,
                keys["s2r_salt"],
                session_id,
                DELTA_SEQ_OFFSET + idx,
                {"d": b64_digests},
                pkt_type=PKT_MANIFEST,
                write_lock=write_lock,
            )

        resume_resp = await _recv_encrypted_control(
            reader,
            r2s_gcm,
            keys["r2s_salt"],
            session_id,
            2,
            timeout=max(SAS_PROMPT_TIMEOUT, DELTA_WAIT_TIMEOUT) if delta_frames else SAS_PROMPT_TIMEOUT,
            chat_session=chat_session,
        )
        if resume_resp.get("status") == "COMPLETED":
            print("[Sender] Receiver confirmed file was already transferred and verified.")
            return
        if resume_resp.get("status") != "READY":
            raise RuntimeError(f"Receiver rejected transfer: {resume_resp.get('reason')}")

        if "bitfield" in resume_resp:
            skip_chunks = ResumeTracker.decode_bitfield_b64(
                resume_resp["bitfield"], total_chunks
            )
        else:
            skip_chunks = {int(c) for c in resume_resp.get("received_chunks", [])}

        processor = ChunkCryptoProcessor(
            keys["s2r_key"], keys["s2r_salt"], session_id, proto_ver=PROTO_VERSION
        )

        streaming_active = True

        final_ack_fut: asyncio.Future[dict] = asyncio.get_running_loop().create_future()

        async def _sender_rx_listener():
            try:
                while True:
                    hdr_bytes = await reader.readexactly(FRAME_HEADER_SIZE)
                    pkt_type, seq_num, is_comp, payload_len = struct.unpack(
                        FRAME_HEADER_FORMAT, hdr_bytes
                    )
                    if pkt_type in CHAT_PACKET_TYPES:
                        if payload_len < 16 or payload_len > MAX_CHAT + 16:
                            raise ValueError(
                                f"Security Alert: Chat frame length ({payload_len} B) out of bounds."
                            )
                        ct = await asyncio.wait_for(
                            reader.readexactly(payload_len), timeout=SOCKET_TIMEOUT
                        )
                        plain = unpack_encrypted_chat_frame(
                            r2s_gcm, keys["r2s_salt"], session_id, pkt_type, seq_num, is_comp, ct
                        )
                        await chat_session.handle(pkt_type, plain, seq_id=seq_num)
                        continue

                    if pkt_type == PKT_CONTROL and seq_num == 3:
                        if payload_len == 0 or payload_len > MAX_HANDSHAKE_SIZE + 16:
                            raise ValueError(
                                f"Security Alert: Control payload length ({payload_len} B) out of bounds."
                            )
                        ct = await asyncio.wait_for(
                            reader.readexactly(payload_len), timeout=SOCKET_TIMEOUT
                        )
                        nonce = build_deterministic_nonce(keys["r2s_salt"], seq_num)
                        aad = build_aad(session_id, pkt_type, seq_num, is_comp)
                        ack_dict = json.loads(r2s_gcm.decrypt(nonce, ct, aad).decode("utf-8"))
                        if not final_ack_fut.done():
                            final_ack_fut.set_result(ack_dict)
                        return

                    raise ValueError(
                        f"Security Alert: Unexpected inbound frame (type={pkt_type}, seq={seq_num})."
                    )
            except asyncio.CancelledError:
                raise
            except Exception as rx_exc:
                if not final_ack_fut.done():
                    final_ack_fut.set_exception(rx_exc)

        rx_listener_task = asyncio.create_task(_sender_rx_listener())
        ping_task = asyncio.create_task(chat_session.ping_loop()) if enable_live_chat else None

        # Phase 4: Pipelined Chunk Streaming + Priority Interleaved Chat
        send_queue: asyncio.Queue = asyncio.Queue(maxsize=PIPELINE_QUEUE_DEPTH)
        loop = asyncio.get_running_loop()
        chunk_digests: list[bytes] = (
            list(delta_digests) if delta_digests is not None else [b""] * total_chunks
        )

        def _read_chunk_at(cid: int) -> bytes:
            if is_folder:
                return folder_stream.read_chunk(cid)
            with open(clean_path, "rb") as f:
                f.seek(cid * CHUNK_SIZE)
                return f.read(CHUNK_SIZE)

        def _encrypt_and_digest(cid: int, raw_chunk: bytes) -> tuple[bool, bytes, bytes]:
            is_comp, enc = processor.encrypt_chunk(
                cid + CHUNK_SEQ_OFFSET, raw_chunk, compress_flag
            )
            d_i = getattr(processor._tls, "last_digest", None)
            if not d_i:
                d_i = compute_chunk_digest(cid, raw_chunk)
            return is_comp, enc, d_i

        def _digest_skipped_chunk(cid: int) -> bytes:
            raw = _read_chunk_at(cid)
            return compute_chunk_digest(cid, raw)

        async def _producer():
            with ThreadPoolExecutor(max_workers=PIPELINE_WORKERS) as pool:
                skipped_futs: list[tuple[int, asyncio.Future]] = []
                for cid in sorted(skip_chunks) if delta_digests is None else ():
                    if 0 <= cid < total_chunks:
                        sfut = loop.run_in_executor(pool, _digest_skipped_chunk, cid)
                        skipped_futs.append((cid, sfut))

                in_flight: list[tuple[int, int, asyncio.Future]] = []
                try:
                    for chunk_id in range(total_chunks):
                        if cancel_event is not None and cancel_event.is_set():
                            raise RuntimeError("Transfer cancelled by user.")
                        if chunk_id in skip_chunks:
                            continue
                        raw_chunk = await asyncio.to_thread(_read_chunk_at, chunk_id)
                        fut = loop.run_in_executor(
                            pool, _encrypt_and_digest, chunk_id, raw_chunk
                        )
                        in_flight.append((chunk_id, len(raw_chunk), fut))
                        if len(in_flight) >= PIPELINE_WORKERS:
                            cid, rlen, done_fut = in_flight.pop(0)
                            is_comp, enc_payload, d_i = await done_fut
                            chunk_digests[cid] = d_i
                            await send_queue.put((cid, is_comp, enc_payload, rlen))

                    for cid, rlen, done_fut in in_flight:
                        is_comp, enc_payload, d_i = await done_fut
                        chunk_digests[cid] = d_i
                        await send_queue.put((cid, is_comp, enc_payload, rlen))
                    in_flight.clear()

                    for cid, sfut in skipped_futs:
                        chunk_digests[cid] = await sfut
                finally:
                    for _, _, fut in in_flight:
                        fut.add_done_callback(_consume_future_quietly)
                    for _, sfut in skipped_futs:
                        sfut.add_done_callback(_consume_future_quietly)

            await send_queue.put(None)

        async def _flush_chat_outbox():
            while not chat_outbox.empty():
                frame = chat_outbox.get_nowait()
                async with write_lock:
                    writer.write(frame)
                    await asyncio.wait_for(writer.drain(), timeout=SOCKET_TIMEOUT)

        producer_task = asyncio.create_task(_producer())
        already_bytes = sum(
            (file_size - c * CHUNK_SIZE if c == total_chunks - 1 else CHUNK_SIZE)
            for c in skip_chunks
            if 0 <= c < total_chunks
        )
        sent_bytes = already_bytes

        try:
            with tqdm(
                total=file_size,
                initial=already_bytes,
                unit="B",
                unit_scale=True,
                desc=f"Sending {filename}",
            ) as pbar:
                while True:
                    await _flush_chat_outbox()
                    if final_ack_fut.done() and final_ack_fut.exception() is not None:
                        raise final_ack_fut.exception()
                    item = await _get_or_check_producer(send_queue, producer_task)
                    if item is None:
                        break
                    cid, is_comp, enc_payload, raw_len = item
                    header = struct.pack(
                        FRAME_HEADER_FORMAT, PKT_CHUNK, cid, is_comp, len(enc_payload)
                    )
                    async with write_lock:
                        writer.write(header)
                        writer.write(enc_payload)
                        await asyncio.wait_for(writer.drain(), timeout=SOCKET_TIMEOUT)
                    await _flush_chat_outbox()
                    pbar.update(raw_len)
                    sent_bytes += raw_len
                    if progress_callback is not None:
                        progress_callback(sent_bytes, file_size)

            await producer_task
            await _flush_chat_outbox()
        except BaseException:
            if ping_task is not None and not ping_task.done():
                ping_task.cancel()
            if not rx_listener_task.done():
                rx_listener_task.cancel()
            await asyncio.gather(
                *(t for t in (ping_task, rx_listener_task) if t is not None),
                return_exceptions=True,
            )
            raise
        finally:
            streaming_active = False
            if ping_task is not None and not ping_task.done():
                ping_task.cancel()
                await asyncio.gather(ping_task, return_exceptions=True)
            if not producer_task.done():
                producer_task.cancel()
                await asyncio.gather(producer_task, return_exceptions=True)

        try:
            if initial_stat is not None:
                post_stat = os.stat(clean_path)
                if (
                    post_stat.st_size != initial_stat.st_size
                    or post_stat.st_mtime_ns != initial_stat.st_mtime_ns
                ):
                    raise RuntimeError(
                        f"Source file '{filename}' was modified during transfer; aborting before EOF."
                    )

            root_hash = compute_root_blake2b(chunk_digests, total_chunks)

            # Phase 5: Send Encrypted & Authenticated EOF Frame
            eof_seq = total_chunks + EOF_SEQ_OFFSET
            await _send_encrypted_control(
                writer,
                s2r_gcm,
                keys["s2r_salt"],
                session_id,
                eof_seq,
                {"blake2b": root_hash, "root_blake2b": root_hash},
                pkt_type=PKT_EOF,
                write_lock=write_lock,
            )

            final_ack = await asyncio.wait_for(final_ack_fut, timeout=SOCKET_TIMEOUT * 2)
            if final_ack.get("status") == "COMPLETED":
                print(f"[Sender] Transfer verified & completed! BLAKE2b: {root_hash}")
            else:
                raise RuntimeError(f"Receiver reported integrity failure: {final_ack}")
        finally:
            if not rx_listener_task.done():
                rx_listener_task.cancel()
            if ping_task is not None and not ping_task.done():
                ping_task.cancel()
            await asyncio.gather(
                *(t for t in (ping_task, rx_listener_task) if t is not None),
                return_exceptions=True,
            )

        if keep_chat_alive:
            await _run_chat_only_loop(
                reader, r2s_gcm, keys["r2s_salt"], session_id, chat_session, cancel_event
            )

    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception as exc:
            logger.debug("Ignored wait_closed exception on sender: %s", exc)


def _unique_folder_target(save_dir: str, safe_folder_name: str, is_resume: bool) -> str:
    """Reuse existing folder on resume, but avoid overwriting a fresh transfer's target."""
    base_target = os.path.join(save_dir, safe_folder_name)
    if is_resume or not os.path.exists(base_target):
        return base_target
    counter = 1
    while os.path.exists(os.path.join(save_dir, f"{safe_folder_name}_{counter}")):
        counter += 1
    return os.path.join(save_dir, f"{safe_folder_name}_{counter}")


async def handle_receiver_session(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    pairing_code: str,
    save_dir: str,
    auto_confirm_sas: bool = False,
    done_event: asyncio.Event | None = None,
    rate_limiter: RateLimiter | None = None,
    one_time_code: bool = False,
    trust_part: bool = False,
    sas_callback=None,
    progress_callback=None,
    delta: bool = False,
    path_label: str = "LAN",
    on_chat_message=None,
    on_chat_status=None,
    on_chat_ready=None,
    keep_chat_alive: bool = False,
    on_error=None,
    raise_on_error: bool = False,
):
    """
    Handle an incoming connection with rate limiting, mandatory Ed25519 TOFU,
    stale-session eviction, exact chunk-length checks, race-safe disk writing,
    and interleaved Step 2 Encrypted Chat + RTT Ping/Pong.
    """
    limiter = rate_limiter or _DEFAULT_RATE_LIMITER
    peer_info = writer.get_extra_info("peername")
    peer_ip = peer_info[0] if peer_info else "unknown"
    print(f"\n[Receiver] Incoming connection from {peer_info}")
    _configure_socket(writer)

    allowed, wait_secs = limiter.check_allowed(peer_ip)
    if not allowed:
        print(
            f"[Security] Connection from {peer_ip} rejected by rate limiter / failure budget ({wait_secs:.1f}s)."
        )
        writer.close()
        try:
            await writer.wait_closed()
        except Exception as exc:
            logger.debug("Close error on rate-limited peer: %s", exc)
        return

    tofu = TOFUManager()
    tracker: ResumeTracker | None = None
    part_file_handle = None
    folder_stream: VirtualFolderStream | None = None
    transfer_completed = False
    handshake_authenticated = False
    part_session_key: str | None = None
    part_session_done: asyncio.Event | None = None
    delta_target: str | None = None
    write_lock = asyncio.Lock()

    try:
        # Phase 1: Receive Versioned SPAKE2 Init
        init_payload = await _recv_raw_handshake(reader)
        if len(init_payload) > 17 and init_payload[0] == PROTO_VERSION:
            proto_ver = init_payload[0]
            session_id = init_payload[1:17]
            peer_spake_msg = init_payload[17:]
        elif len(init_payload) > 16:
            proto_ver = 1
            session_id = init_payload[:16]
            peer_spake_msg = init_payload[16:]
        else:
            raise ValueError("Invalid SPAKE2 initialization payload.")

        if proto_ver != PROTO_VERSION:
            await _send_raw_handshake(
                writer,
                f"UNSUPPORTED_VERSION: peer sent {proto_ver}, receiver requires {PROTO_VERSION}".encode(),
            )
            raise ValueError(f"Unsupported protocol version: {proto_ver} (expected {PROTO_VERSION})")

        async with _get_handshake_semaphore():
            spake, outbound_msg = await asyncio.to_thread(create_pake_session, pairing_code)
        await _send_raw_handshake(writer, outbound_msg)

        async with _get_handshake_semaphore():
            keys = await asyncio.to_thread(
                finalize_pake_session, spake, peer_spake_msg, session_id, proto_ver
            )
        s2r_gcm = AESGCM(keys["s2r_key"])
        r2s_gcm = AESGCM(keys["r2s_key"])

        # Phase 2: Verify Sender Key Confirmation + Mandatory Ed25519 TOFU
        sender_confirm = await _recv_encrypted_control(
            reader, s2r_gcm, keys["s2r_salt"], session_id, 1
        )
        if sender_confirm.get("verify") != "SENDER_OK":
            raise PermissionError("Invalid sender key confirmation.")

        peer_pub_hex = sender_confirm.get("pub_key")
        peer_sig_hex = sender_confirm.get("sig")
        if not peer_pub_hex or not peer_sig_hex:
            raise PermissionError("Security Alert: Sender omitted mandatory Ed25519 identity.")

        expected_tx_transcript = _tofu_transcript(b"SENDER_OK", session_id, keys)
        if not tofu.verify_signature(peer_pub_hex, peer_sig_hex, expected_tx_transcript):
            raise PermissionError("Security Alert: Sender Ed25519 signature verification failed!")

        trust_status, peer_id = tofu.check_peer_trust(peer_pub_hex)
        if trust_status == "CONFLICT":
            raise PermissionError(
                f"TOFU Security Alert: Sender {peer_id} key conflicts with trusted_peers.json!"
            )
        peer_trusted = trust_status == "TRUSTED"
        handshake_authenticated = True
        limiter.record_success(peer_ip)

        detected_path = str(sender_confirm.get("path_label") or path_label)

        pub_hex = tofu.get_public_bytes().hex()
        sig_hex = tofu.sign(_tofu_transcript(b"RECEIVER_OK", session_id, keys)).hex()
        await _send_encrypted_control(
            writer,
            r2s_gcm,
            keys["r2s_salt"],
            session_id,
            1,
            {
                "verify": "RECEIVER_OK",
                "proto_ver": PROTO_VERSION,
                "pub_key": pub_hex,
                "sig": sig_hex,
                **({"delta": True} if delta else {}),
            },
            write_lock=write_lock,
        )

        async def _send_chat_frame_rx(msg_type: int, payload: bytes):
            async with write_lock:
                seq_num = chat_session.next_tx_seq(msg_type)
                frame = pack_encrypted_chat_frame(
                    r2s_gcm, keys["r2s_salt"], session_id, msg_type, seq_num, payload
                )
                writer.write(frame)
                await asyncio.wait_for(writer.drain(), timeout=SOCKET_TIMEOUT)

        chat_session = ChatSession(
            send_frame=_send_chat_frame_rx,
            path_label=detected_path,
            on_message=on_chat_message,
            on_status=on_chat_status,
        )
        if on_chat_ready is not None:
            on_chat_ready(chat_session)

        # Phase 3: Receive Encrypted Metadata & Manifest Batches
        meta = await _recv_encrypted_control(
            reader,
            s2r_gcm,
            keys["s2r_salt"],
            session_id,
            2,
            timeout=max(SOCKET_TIMEOUT, DELTA_WAIT_TIMEOUT) if delta else SOCKET_TIMEOUT,
            chat_session=chat_session,
        )

        if meta.get("chat_only"):
            print(f"[Security] Short Authentication String (SAS): [{keys['sas_pin']}]")
            if not auto_confirm_sas and not peer_trusted:
                if sas_callback is not None:
                    approved = await sas_callback(keys["sas_pin"], peer_id)
                else:
                    approved = await _prompt_sas_default(keys["sas_pin"], "sender")
                if not approved:
                    raise PermissionError("Chat session aborted by receiver (SAS mismatch).")
            if not peer_trusted:
                tofu.save_trusted_peer(peer_id, peer_pub_hex)
            await _run_chat_only_loop(
                reader, s2r_gcm, keys["s2r_salt"], session_id, chat_session, done_event
            )
            return

        raw_filename = str(meta["filename"])
        file_size = int(meta["file_size"])
        is_folder = bool(meta.get("is_folder", False))
        expected_root_blake2b = str(meta.get("root_blake2b", ""))
        manifest_batches = int(meta.get("manifest_batches", 0))
        manifest: list[dict] = list(meta.get("manifest", []))

        for idx in range(manifest_batches):
            batch_pkt = await _recv_encrypted_control(
                reader,
                s2r_gcm,
                keys["s2r_salt"],
                session_id,
                MANIFEST_SEQ_OFFSET + idx,
                expected_type=PKT_MANIFEST,
                chat_session=chat_session,
            )
            batch_items = batch_pkt.get("batch", [])
            if not isinstance(batch_items, list):
                raise ValueError("Invalid manifest batch structure.")
            manifest.extend(batch_items)
            if len(manifest) > MAX_MANIFEST_FILES:
                raise ValueError(f"Manifest exceeds maximum file count ({MAX_MANIFEST_FILES}).")

        sender_digests: list[bytes] = []
        delta_batches = int(meta.get("delta_batches", 0))
        if delta_batches:
            delta_total = (file_size + CHUNK_SIZE - 1) // CHUNK_SIZE if file_size > 0 else 0
            if (
                not delta
                or is_folder
                or not (0 < file_size <= MAX_FILE_SIZE)
                or delta_batches != (delta_total + DELTA_DIGESTS_PER_BATCH - 1) // DELTA_DIGESTS_PER_BATCH
            ):
                raise ValueError("Security Alert: Unsolicited or malformed delta-sync digest batches.")
            for idx in range(delta_batches):
                dpkt = await _recv_encrypted_control(
                    reader,
                    s2r_gcm,
                    keys["s2r_salt"],
                    session_id,
                    DELTA_SEQ_OFFSET + idx,
                    expected_type=PKT_MANIFEST,
                    chat_session=chat_session,
                )
                raw_d = base64.b64decode(str(dpkt.get("d", "")), validate=True)
                if (
                    not raw_d
                    or len(raw_d) % CHUNK_DIGEST_SIZE
                    or len(raw_d) > DELTA_DIGESTS_PER_BATCH * CHUNK_DIGEST_SIZE
                ):
                    raise ValueError("Security Alert: Invalid delta digest batch size.")
                sender_digests.extend(
                    raw_d[i : i + CHUNK_DIGEST_SIZE] for i in range(0, len(raw_d), CHUNK_DIGEST_SIZE)
                )
            if len(sender_digests) != delta_total:
                raise ValueError("Security Alert: Delta digest count does not match total chunks.")

        receipt_key = (raw_filename, file_size, expected_root_blake2b)
        cached_path = _COMPLETED_TRANSFERS.get(receipt_key)
        if expected_root_blake2b and not delta and cached_path and os.path.exists(cached_path):
            await _send_encrypted_control(
                writer, r2s_gcm, keys["r2s_salt"], session_id, 2, {"status": "COMPLETED"}, write_lock=write_lock
            )
            transfer_completed = True
            return

        _probe_base = sanitize_component(
            os.path.basename(raw_filename.replace("\\", "/")), fallback="unnamed_transfer.bin"
        )
        part_session_key = os.path.abspath(os.path.join(save_dir, f"{_probe_base}.part"))
        part_session_done = await _claim_part_session(part_session_key)

        expected_chunks_calc = (file_size + CHUNK_SIZE - 1) // CHUNK_SIZE if file_size > 0 else 0
        tracker = ResumeTracker(
            save_dir,
            raw_filename,
            file_size,
            expected_chunks_calc,
            is_folder=is_folder,
            expected_root_blake2b=expected_root_blake2b,
        )

        try:
            expected_chunks = validate_disk_and_bounds(
                save_dir,
                file_size,
                already_received_bytes=tracker.already_received_bytes,
            )
            if is_folder:
                safe_folder_name = sanitize_manifest_relpath(
                    os.path.basename(raw_filename.replace("\\", "/")) or "folder_transfer"
                )
                folder_target = _unique_folder_target(
                    save_dir, safe_folder_name, is_resume=bool(tracker.received_chunks)
                )
                folder_stream = VirtualFolderStream(folder_target, manifest=manifest, mode="w")
                if folder_stream.total_size != file_size:
                    raise ValueError("Manifest file size sum does not match declared total.")
            else:
                strict_sanitize_filename(raw_filename, save_dir)
        except Exception as policy_err:
            if not tracker.received_chunks:
                tracker.purge_corrupted()
            await _send_encrypted_control(
                writer,
                r2s_gcm,
                keys["r2s_salt"],
                session_id,
                2,
                {"status": "REJECTED", "reason": str(policy_err)},
                write_lock=write_lock,
            )
            raise

        print(f"[Security] Short Authentication String (SAS): [{keys['sas_pin']}]")
        if not auto_confirm_sas and not peer_trusted:
            if sas_callback is not None:
                approved = await sas_callback(keys["sas_pin"], peer_id)
            else:
                approved = await _prompt_sas_default(keys["sas_pin"], "sender")
            if not approved:
                await _send_encrypted_control(
                    writer,
                    r2s_gcm,
                    keys["r2s_salt"],
                    session_id,
                    2,
                    {"status": "REJECTED", "reason": "User rejected SAS verification."},
                    write_lock=write_lock,
                )
                raise PermissionError("Transfer aborted by receiver (SAS mismatch).")
        elif peer_trusted:
            print(f"[Security] Peer {peer_id} verified via Ed25519 TOFU.")

        if not peer_trusted:
            tofu.save_trusted_peer(peer_id, peer_pub_hex)

        def _expected_chunk_len(cid: int) -> int:
            if cid < expected_chunks - 1:
                return CHUNK_SIZE
            return file_size - (cid * CHUNK_SIZE)

        def _verify_persisted_chunk(cid: int) -> bool:
            try:
                exp_len = _expected_chunk_len(cid)
                if is_folder:
                    data = folder_stream.read_chunk(cid)
                else:
                    with open(tracker.part_path, "rb") as rf:
                        rf.seek(cid * CHUNK_SIZE)
                        data = rf.read(exp_len)
                if len(data) != exp_len:
                    return False
                return compute_chunk_digest(cid, data) == tracker.get_chunk_digest(cid)
            except Exception:
                return False

        if tracker.received_chunks and not trust_part:
            _vsem = asyncio.Semaphore(PIPELINE_WORKERS)

            async def _check(cid: int):
                async with _vsem:
                    return cid, await asyncio.to_thread(_verify_persisted_chunk, cid)

            for cid, ok in await asyncio.gather(*(_check(c) for c in sorted(tracker.received_chunks))):
                if not ok:
                    tracker.clear_chunk(cid)

        if sender_digests and delta and not is_folder:
            old_path = os.path.join(tracker.save_dir, tracker.safe_base)
            if os.path.isfile(old_path) and not os.path.islink(old_path):
                delta_target = old_path
                if not tracker.received_chunks:
                    seed_cancel = threading.Event()
                    try:
                        seeded = await asyncio.to_thread(
                            _seed_part_from_existing,
                            old_path,
                            tracker,
                            sender_digests,
                            file_size,
                            expected_chunks,
                            seed_cancel,
                        )
                    finally:
                        seed_cancel.set()
                    print(f"[Receiver] Delta sync: {seeded}/{expected_chunks} chunks reused from existing file.")

        ready_msg = {"status": "READY", "bitfield": tracker.encode_bitfield_b64()}
        await _send_encrypted_control(
            writer, r2s_gcm, keys["r2s_salt"], session_id, 2, ready_msg, write_lock=write_lock
        )

        processor = ChunkCryptoProcessor(
            keys["s2r_key"], keys["s2r_salt"], session_id, proto_ver=proto_ver
        )
        if not is_folder:
            part_file_handle = open(tracker.part_path, "r+b")

        # Phase 4: Pipelined Receive + Race-Safe Writer Worker + Interleaved Chat/Ping
        write_queue: asyncio.Queue = asyncio.Queue(maxsize=PIPELINE_QUEUE_DEPTH)
        loop = asyncio.get_running_loop()
        seen_in_session: set[int] = set()

        def _write_chunk_sync(cid: int, data: bytes, digest: bytes):
            exp_len = _expected_chunk_len(cid)
            if len(data) != exp_len:
                raise ValueError(
                    f"Writer rejected chunk {cid} with invalid length {len(data)} (expected {exp_len})."
                )
            if is_folder:
                folder_stream.write_chunk(cid, data)
                tracker.mark_received(
                    cid, digest=digest, sync_callback=folder_stream.fsync_dirty_files
                )
            else:
                part_file_handle.seek(cid * CHUNK_SIZE)
                part_file_handle.write(data)
                tracker.mark_received(cid, digest=digest, file_handle=part_file_handle)

        async def _writer_worker(pbar: tqdm) -> str:
            claimed_digest = ""
            while True:
                item = await write_queue.get()
                if item[0] == "EOF":
                    claimed_digest = item[1]
                    break
                if item[0] == "ABORT":
                    break
                _, cid, raw_data, d_i = item
                await asyncio.to_thread(_write_chunk_sync, cid, raw_data, d_i)
                pbar.update(len(raw_data))
                if progress_callback is not None:
                    progress_callback(tracker.already_received_bytes, file_size)
            return claimed_digest

        def _decrypt_with_digest(
            cid: int, is_comp: bool, enc_payload: bytes, exp_len: int
        ) -> tuple[bytes, bytes]:
            raw = processor.decrypt_chunk(
                cid + CHUNK_SEQ_OFFSET, is_comp, enc_payload, expected_len=exp_len
            )
            d_i = getattr(processor._tls, "last_digest", None)
            if not d_i:
                d_i = compute_chunk_digest(cid, raw)
            return raw, d_i

        pre_existing_chunks = set(tracker.received_chunks)

        with tqdm(
            total=file_size,
            initial=tracker.already_received_bytes,
            unit="B",
            unit_scale=True,
            desc=f"Receiving {os.path.basename(raw_filename)}",
        ) as pbar:
            writer_task = asyncio.create_task(_writer_worker(pbar))
            with ThreadPoolExecutor(max_workers=PIPELINE_WORKERS) as pool:
                in_flight: list[tuple[int, asyncio.Future]] = []
                try:
                    while True:
                        header_bytes = await asyncio.wait_for(
                            reader.readexactly(FRAME_HEADER_SIZE), timeout=SOCKET_TIMEOUT
                        )
                        pkt_type, seq_id, is_comp, payload_len = struct.unpack(
                            FRAME_HEADER_FORMAT, header_bytes
                        )

                        if pkt_type == PKT_CHUNK:
                            if seq_id >= expected_chunks:
                                raise ValueError(
                                    f"Security Alert: Out-of-bounds chunk_id ({seq_id})."
                                )
                            if seq_id in seen_in_session:
                                raise ValueError(
                                    f"Security Alert: Duplicate/replayed chunk_id ({seq_id}) in session."
                                )
                            seen_in_session.add(seq_id)
                            if payload_len == 0 or payload_len > MAX_ENCRYPTED_CHUNK_SIZE:
                                raise ValueError(
                                    f"Security Alert: Invalid chunk payload size ({payload_len} B)."
                                )

                            enc_payload = await asyncio.wait_for(
                                reader.readexactly(payload_len), timeout=SOCKET_TIMEOUT
                            )
                            exp_len = _expected_chunk_len(seq_id)
                            fut = loop.run_in_executor(
                                pool,
                                _decrypt_with_digest,
                                seq_id,
                                is_comp,
                                enc_payload,
                                exp_len,
                            )
                            in_flight.append((seq_id, fut))
                            if len(in_flight) >= PIPELINE_WORKERS:
                                cid, done_fut = in_flight.pop(0)
                                raw_data, d_i = await done_fut
                                await _put_or_check_writer(
                                    write_queue, writer_task, ("CHUNK", cid, raw_data, d_i)
                                )

                        elif pkt_type in CHAT_PACKET_TYPES:
                            if payload_len < 16 or payload_len > MAX_CHAT + 16:
                                raise ValueError(
                                    f"Security Alert: Invalid chat frame size ({payload_len} B)."
                                )
                            enc_chat = await asyncio.wait_for(
                                reader.readexactly(payload_len), timeout=SOCKET_TIMEOUT
                            )
                            plain_chat = unpack_encrypted_chat_frame(
                                s2r_gcm,
                                keys["s2r_salt"],
                                session_id,
                                pkt_type,
                                seq_id,
                                is_comp,
                                enc_chat,
                            )
                            await chat_session.handle(pkt_type, plain_chat, seq_id=seq_id)

                        elif pkt_type == PKT_EOF:
                            expected_eof_seq = expected_chunks + EOF_SEQ_OFFSET
                            if seq_id != expected_eof_seq:
                                raise ValueError("Security Alert: Invalid EOF sequence number.")
                            if payload_len == 0 or payload_len > MAX_HANDSHAKE_SIZE:
                                raise ValueError("Invalid EOF frame size.")
                            eof_cipher = await asyncio.wait_for(
                                reader.readexactly(payload_len), timeout=SOCKET_TIMEOUT
                            )
                            eof_nonce = build_deterministic_nonce(keys["s2r_salt"], seq_id)
                            eof_aad = build_aad(session_id, PKT_EOF, seq_id, is_comp)
                            eof_plain = s2r_gcm.decrypt(eof_nonce, eof_cipher, eof_aad)
                            eof_data = json.loads(eof_plain.decode("utf-8"))

                            for cid, done_fut in in_flight:
                                raw_data, d_i = await done_fut
                                await _put_or_check_writer(
                                    write_queue, writer_task, ("CHUNK", cid, raw_data, d_i)
                                )
                            in_flight.clear()

                            claimed = eof_data.get("root_blake2b") or eof_data.get("blake2b", "")
                            await _put_or_check_writer(write_queue, writer_task, ("EOF", claimed))
                            break
                        else:
                            raise ValueError(f"Unexpected packet type: {pkt_type}")

                except BaseException:
                    pending = [f for _, f in in_flight if not f.done()]
                    if pending:
                        await asyncio.wait(pending, timeout=5.0)
                    for cid, done_fut in in_flight:
                        if done_fut.done() and not done_fut.cancelled() and done_fut.exception() is None:
                            if writer_task.done():
                                continue
                            raw_data, d_i = done_fut.result()
                            try:
                                await _put_or_check_writer(
                                    write_queue, writer_task, ("CHUNK", cid, raw_data, d_i)
                                )
                            except Exception as drain_exc:
                                logger.debug("Drain put failed: %s", drain_exc)
                        else:
                            done_fut.add_done_callback(_consume_future_quietly)
                    in_flight.clear()
                    if not writer_task.done():
                        try:
                            await _put_or_check_writer(write_queue, writer_task, ("ABORT",))
                            await asyncio.wait_for(writer_task, timeout=15.0)
                        except (asyncio.CancelledError, Exception) as abort_exc:
                            logger.debug("Writer abort wait skipped: %s", abort_exc)
                    raise

            claimed_hash = await writer_task

        if part_file_handle is not None:
            part_file_handle.flush()
            try:
                os.fsync(part_file_handle.fileno())
            except OSError:
                pass
            part_file_handle.close()
            part_file_handle = None
        if folder_stream is not None:
            folder_stream.fsync_dirty_files()

        # Phase 5: Completeness & Root BLAKE2b Verification
        if len(tracker.received_chunks) != expected_chunks:
            raise ValueError(
                f"Truncation detected: received {len(tracker.received_chunks)}/{expected_chunks} chunks."
            )

        computed_hash = compute_root_blake2b(
            tracker.get_all_digests_concat(), expected_chunks
        )
        if computed_hash != claimed_hash:
            try:
                await _send_encrypted_control(
                    writer, r2s_gcm, keys["r2s_salt"], session_id, 3,
                    {"status": "FAILED", "reason": "root BLAKE2b mismatch"},
                    write_lock=write_lock,
                )
            except Exception as ack_exc:
                logger.debug("Could not send FAILED ack: %s", ack_exc)
            if pre_existing_chunks:
                tracker.purge_corrupted()
                raise ValueError(
                    "Source file changed or resume state mismatched root BLAKE2b! "
                    "Stale partial file purged; retry transfer."
                )
            tracker.purge_corrupted()
            raise ValueError(
                "Security Alert: BLAKE2b root hash mismatch! Corrupted data purged."
            )

        if is_folder:
            folder_stream.finalize_empty_files()
            final_path = folder_stream.root_dir
        else:
            if delta_target is not None:
                final_path = delta_target
            else:
                safe_name = strict_sanitize_filename(raw_filename, save_dir)
                final_path = os.path.join(save_dir, safe_name)
            _replace_with_retry(tracker.part_path, final_path)

        _COMPLETED_TRANSFERS[(raw_filename, file_size, computed_hash)] = final_path
        await _send_encrypted_control(
            writer, r2s_gcm, keys["r2s_salt"], session_id, 3, {"status": "COMPLETED"}, write_lock=write_lock
        )
        tracker.cleanup()

        if one_time_code and not keep_chat_alive:
            limiter.mark_code_consumed()

        print(f"[Receiver] Verified and saved to: {final_path}")
        print(f"[Receiver] BLAKE2b: {computed_hash}")
        transfer_completed = True

        if keep_chat_alive:
            await _run_chat_only_loop(
                reader, s2r_gcm, keys["s2r_salt"], session_id, chat_session, done_event
            )

    except asyncio.CancelledError:
        print("[Receiver] Stale session superseded by a newer connection.")
        raise
    except Exception as exc:
        if not handshake_authenticated:
            backoff = limiter.record_failure(peer_ip)
            await asyncio.sleep(backoff)
        print(f"[Security / Protocol Error] {_format_exc(exc)}")
        print("[Receiver] Session rejected/aborted. Still listening for valid peer connection...")
        if on_error is not None:
            try:
                on_error(exc)
            except Exception as cb_exc:
                logger.debug("on_error callback failed: %s", cb_exc)
        if raise_on_error:
            raise
    finally:
        if tracker is not None and not transfer_completed and len(tracker.received_chunks) > 0:
            try:
                sync_cb = folder_stream.fsync_dirty_files if folder_stream is not None else None
                tracker.save_state(file_handle=part_file_handle, sync_callback=sync_cb)
            except Exception as exc:
                logger.debug("Failed to save state on exit: %s", exc)
        if part_file_handle is not None:
            try:
                part_file_handle.close()
            except Exception as exc:
                logger.debug("Failed to close part handle: %s", exc)
        await _release_part_session(part_session_key, part_session_done)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception as exc:
            logger.debug("Ignored wait_closed exception on receiver: %s", exc)
        if transfer_completed and done_event is not None and not keep_chat_alive:
            done_event.set()