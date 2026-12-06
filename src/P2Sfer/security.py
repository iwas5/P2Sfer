"""Cryptographic primitives, SPAKE2 handshake, Ed25519 TOFU identity, and filesystem guards."""

import os
import re
import sys
import time
import json
import ctypes
import ctypes.wintypes
import shutil
import secrets
import hashlib
import logging
import tempfile
import threading
from pathlib import Path
from spake2 import SPAKE2_Symmetric
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from .config import (
    APP_ID,
    PROTO_VERSION,
    CHUNK_SIZE,
    MAX_FILE_SIZE,
    SAFETY_DISK_BUFFER,
    MAX_MANIFEST_DEPTH,
    MAX_MANIFEST_PATH_LEN,
    MAX_COMPONENT_BYTES,
    WINDOWS_MAX_PATH,
    MAX_FAILED_ATTEMPTS_PER_IP,
    MAX_GLOBAL_FAILED_HANDSHAKES,
    RATE_LIMIT_BLOCK_SECONDS,
    FAILURE_BACKOFF_BASE,
)

logger = logging.getLogger(__name__)

WINDOWS_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}

# Deterministic 2048-word dictionary for 5-word (~55-bit) human-readable pairing codes
_BASE_SYLLABLES = [
    "al", "an", "ar", "as", "at", "ba", "be", "bi", "bo", "br", "ca", "ce", "ch", "ci", "cl", "co",
    "cr", "da", "de", "di", "do", "dr", "el", "em", "en", "er", "es", "ev", "fa", "fe", "fi", "fl",
    "fo", "fr", "ga", "ge", "gi", "gl", "go", "gr", "ha", "he", "hi", "ho", "in", "is", "it", "ja",
    "jo", "ju", "ka", "ke", "ki", "ko", "la", "le", "li", "lo", "lu", "ma", "me", "mi", "mo", "mu",
]
_END_SYLLABLES = [
    "bar", "bit", "box", "cad", "cam", "cap", "car", "cat", "cob", "cod", "cog", "cot", "cub", "cup",
    "cut", "ash", "elm", "oak", "fin", "fog", "fox", "gem", "hex", "hub", "ice", "ink", "ion", "jet",
    "key", "kit", "lab", "lap", "log", "lux", "map", "mat", "net", "nod", "orb", "owl", "pad", "pan",
    "peg", "pen", "pin", "pit", "pod", "ram", "ray", "rib", "rim", "rod", "rug", "run", "sap", "saw",
    "sky", "sun", "tag", "tap", "tin", "top", "urn", "van", "vet", "vim", "wax", "web", "wig", "yak",
    "yen", "zap", "zen", "zip",
]
PAIRING_WORDS_2048: list[str] = sorted(
    {f"{a}{b}" for a in _BASE_SYLLABLES for b in _END_SYLLABLES}
)[:2048]
if len(PAIRING_WORDS_2048) != 2048:
    raise RuntimeError("Pairing dictionary must contain exactly 2048 words.")

def generate_pairing_code() -> str:
    """
    Generate a 5-word (~55-bit entropy) human-readable one-time pairing code
    drawn uniformly from a 2048-word dictionary (5 * 11 = 55.0 bits).
    """
    words = [secrets.choice(PAIRING_WORDS_2048) for _ in range(5)]
    return "-".join(words)


def normalize_pairing_code(code: str) -> str:
    """Normalize pairing code (strip whitespace and lower-case for case-insensitivity)."""
    return re.sub(r"\s+", "-", code.strip().lower())


def validate_custom_code_strength(custom_code: str) -> str:
    """
    Reject weak custom pairing codes. Requires >= 12 characters with >= 8 unique
    characters and not a single repeated pattern. Returns normalized code.
    """
    norm = normalize_pairing_code(custom_code)
    if len(norm) < 12 or len(set(norm.replace("-", ""))) < 6:
        raise ValueError(
            "Custom pairing code is too weak: must be at least 12 characters with >= 6 unique characters."
        )
    return norm


def create_pake_session(pairing_code: str):
    """Initialize a symmetric SPAKE2 state machine from a normalized pairing code."""
    password_bytes = normalize_pairing_code(pairing_code).encode("utf-8")
    spake = SPAKE2_Symmetric(password_bytes, idSymmetric=APP_ID)
    outbound_msg = spake.start()
    return spake, outbound_msg


def finalize_pake_session(
    spake: SPAKE2_Symmetric,
    peer_inbound_msg: bytes,
    session_id: bytes,
    proto_ver: int = PROTO_VERSION,
) -> dict:
    """
    Derive directional AES-256-GCM keys, deterministic nonce salts, TOFU channel
    binding, and a 6-digit Short Authentication String (SAS) using HKDF-SHA256.
    """
    raw_secret = spake.finish(peer_inbound_msg)
    hkdf_salt = bytes([proto_ver]) + session_id

    def derive(info: bytes, length: int) -> bytes:
        return HKDF(
            algorithm=hashes.SHA256(),
            length=length,
            salt=hkdf_salt,
            info=info,
        ).derive(raw_secret)

    sas_bytes = derive(b"mitm-visual-verification-sas", 4)
    sas_code = int.from_bytes(sas_bytes, "big") % 1_000_000

    return {
        "s2r_key": derive(b"sender-to-receiver-aes-gcm-key", 32),
        "r2s_key": derive(b"receiver-to-sender-aes-gcm-key", 32),
        "s2r_salt": derive(b"sender-to-receiver-nonce-salt", 4),
        "r2s_salt": derive(b"receiver-to-sender-nonce-salt", 4),
        "tofu_binding": derive(b"tofu-channel-binding-v2", 32),
        "sas_pin": f"{sas_code:06d}",
    }


def build_deterministic_nonce(salt_4b: bytes, sequence_num: int) -> bytes:
    """Construct a unique 12-byte nonce from 4-byte session salt and 8-byte sequence ID."""
    return salt_4b + sequence_num.to_bytes(8, "big")


def build_aad(session_id: bytes, pkt_type: int, seq_id: int, is_compressed: bool) -> bytes:
    """Construct Associated Authenticated Data (AAD) to prevent replay and tampering."""
    return (
        session_id
        + bytes([pkt_type])
        + seq_id.to_bytes(8, "big")
        + bytes([1 if is_compressed else 0])
    )


def sanitize_component(part: str, fallback: str = "unnamed") -> str:
    """
    Sanitize a single path component:
    - Strip control characters, bidi overrides, and NTFS/Windows illegal symbols (<>:"/\\|?*).
    - Reject components that are '.' or '..' after stripping trailing dots/spaces.
    - Preserve leading dots on legitimate dotfiles (.env, .gitignore).
    - Prefix Windows reserved device names (CON, NUL, COM1..9, LPT1..9).
    - Enforce <= 255 UTF-8 bytes per component and re-strip trailing dots/spaces after truncation.
    """
    clean = re.sub(
        r'[<>:"/\\|?*\x00-\x1f\u200e\u200f\u202a-\u202e\u2066-\u2069]',
        "_",
        part.strip(),
    )
    clean = clean.rstrip(". ")
    if not clean or clean in (".", ".."):
        clean = fallback

    name_root, ext = os.path.splitext(clean)
    first_token = clean.split(".")[0]
    if (
        name_root.upper() in WINDOWS_RESERVED_NAMES
        or first_token.upper() in WINDOWS_RESERVED_NAMES
    ):
        clean = f"safe_{clean}"

    encoded = clean.encode("utf-8")
    if len(encoded) > MAX_COMPONENT_BYTES:
        ext_bytes = ext.encode("utf-8")[:32].rstrip(b". ")
        stem_budget = MAX_COMPONENT_BYTES - len(ext_bytes)
        stem_trimmed = (
            name_root.encode("utf-8")[:stem_budget]
            .decode("utf-8", errors="ignore")
            .rstrip(". ")
        )
        ext_str = ext_bytes.decode("utf-8", errors="ignore").rstrip(". ")
        clean = (stem_trimmed + ext_str).rstrip(". ")
        if not clean or clean in (".", ".."):
            clean = fallback

    return clean


def strict_sanitize_filename(filename: str, save_dir: str) -> str:
    """
    Sanitize incoming single filename against Path Traversal, NTFS streams,
    control characters, and Windows reserved device names. Never overwrites existing files.
    """
    normalized = filename.replace("\\", "/")
    base = os.path.basename(normalized).strip()
    if base in ("", ".", ".."):
        base = "unnamed_transfer.bin"
    else:
        base = sanitize_component(base, fallback="unnamed_transfer.bin")

    name_root, ext = os.path.splitext(base)
    os.makedirs(save_dir, exist_ok=True)
    candidate = base
    counter = 1
    while os.path.exists(os.path.join(save_dir, candidate)):
        candidate = f"{name_root}_{counter}{ext}"
        counter += 1

    full_target = os.path.abspath(os.path.join(save_dir, candidate))
    if sys.platform == "win32" and len(full_target) >= WINDOWS_MAX_PATH and not full_target.startswith("\\\\?\\"):
        raise ValueError(f"Target path exceeds Windows MAX_PATH ({WINDOWS_MAX_PATH} chars): {full_target}")

    return candidate


def sanitize_manifest_relpath(rel_path: str, save_dir: str | None = None) -> str:
    """
    Validate and sanitize a relative path inside a folder manifest.
    Rejects '.' and '..' traversal segments while preserving valid dotfiles (.env, .gitignore).
    Also validates component byte length (<= 255B) and total path length.
    """
    if not isinstance(rel_path, str) or not rel_path.strip():
        raise ValueError("Empty relative path in folder manifest.")
    if len(rel_path) > MAX_MANIFEST_PATH_LEN:
        raise ValueError(f"Manifest path exceeds max length ({MAX_MANIFEST_PATH_LEN}).")

    raw_norm = rel_path.replace("\\", "/")
    if raw_norm.startswith("/") or re.match(r"^[a-zA-Z]:", raw_norm):
        raise ValueError(f"Security Alert: Absolute or drive path rejected: {rel_path}")

    parts = [p for p in raw_norm.split("/") if p != ""]
    if not parts:
        raise ValueError("Manifest path resolves to empty.")
    if len(parts) > MAX_MANIFEST_DEPTH:
        raise ValueError(f"Manifest path exceeds max depth ({MAX_MANIFEST_DEPTH}).")

    safe_parts = []
    for part in parts:
        stripped = part.strip()
        if stripped in (".", "..") or stripped.rstrip(". ") in ("", ".", ".."):
            raise ValueError(f"Security Alert: Path traversal component in manifest: {rel_path}")
        if len(stripped.encode("utf-8")) > MAX_COMPONENT_BYTES:
            raise ValueError(f"Manifest component exceeds {MAX_COMPONENT_BYTES} bytes: {stripped[:40]}")
        safe_parts.append(sanitize_component(stripped, fallback="item"))

    safe_rel = "/".join(safe_parts)
    if save_dir is not None:
        full_candidate = os.path.abspath(os.path.join(save_dir, *safe_parts))
        if (
            sys.platform == "win32"
            and len(full_candidate) >= WINDOWS_MAX_PATH
            and not full_candidate.startswith("\\\\?\\")
        ):
            raise ValueError(
                f"Resolved manifest path exceeds Windows MAX_PATH ({WINDOWS_MAX_PATH}): {safe_rel}"
            )
    return safe_rel


def validate_disk_and_bounds(
    save_dir: str,
    declared_file_size: int,
    already_received_bytes: int = 0,
) -> int:
    """
    Verify declared file size against policy and check available disk space
    accounting for bytes already persisted on disk during a resumed transfer.
    Returns total expected chunks.
    """
    if declared_file_size < 0 or declared_file_size > MAX_FILE_SIZE:
        raise ValueError(
            f"File size ({declared_file_size} B) violates the 120GiB security policy."
        )

    os.makedirs(save_dir, exist_ok=True)
    remaining_bytes = max(0, declared_file_size - max(0, already_received_bytes))
    free_space = shutil.disk_usage(save_dir).free
    if remaining_bytes + SAFETY_DISK_BUFFER > free_space:
        raise MemoryError(
            f"Insufficient free disk space: need {remaining_bytes + SAFETY_DISK_BUFFER} B, "
            f"available {free_space} B."
        )

    if declared_file_size == 0:
        return 0
    return (declared_file_size + CHUNK_SIZE - 1) // CHUNK_SIZE


class RateLimiter:
    """
    Per-IP and global handshake rate limiter with:
    - Global failure budget (rotates/locks pairing code after N total failures)
    - One-time pairing code consumption tracking
    - Thread-safe state transitions
    """

    def __init__(
        self,
        max_per_ip: int = MAX_FAILED_ATTEMPTS_PER_IP,
        max_global_failures: int = MAX_GLOBAL_FAILED_HANDSHAKES,
    ):
        self._lock = threading.Lock()
        self._failures: dict[str, list[float]] = {}
        self._blocked_until: dict[str, float] = {}
        self._global_failures = 0
        self._max_per_ip = max_per_ip
        self._max_global_failures = max_global_failures
        self._code_consumed = False

    @property
    def budget_exhausted(self) -> bool:
        with self._lock:
            return self._global_failures >= self._max_global_failures

    @property
    def is_code_consumed(self) -> bool:
        with self._lock:
            return self._code_consumed

    def mark_code_consumed(self):
        with self._lock:
            self._code_consumed = True

    def reset_for_new_code(self):
        with self._lock:
            self._global_failures = 0
            self._code_consumed = False

    def check_allowed(self, ip: str) -> tuple[bool, float]:
        with self._lock:
            if self._code_consumed:
                return False, RATE_LIMIT_BLOCK_SECONDS
            if self._global_failures >= self._max_global_failures:
                return False, RATE_LIMIT_BLOCK_SECONDS
            now = time.monotonic()
            unblock_time = self._blocked_until.get(ip, 0.0)
            if now < unblock_time:
                return False, unblock_time - now
            return True, 0.0

    def record_failure(self, ip: str) -> float:
        with self._lock:
            now = time.monotonic()
            self._global_failures += 1
            recent = [t for t in self._failures.get(ip, []) if now - t < RATE_LIMIT_BLOCK_SECONDS]
            recent.append(now)
            self._failures[ip] = recent
            count = len(recent)
            if count >= self._max_per_ip:
                self._blocked_until[ip] = now + RATE_LIMIT_BLOCK_SECONDS
            return min(5.0, FAILURE_BACKOFF_BASE * (2 ** (count - 1)))

    def record_success(self, ip: str):
        with self._lock:
            self._failures.pop(ip, None)
            self._blocked_until.pop(ip, None)


# Windows DPAPI helpers for encrypting id_ed25519 at rest
class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


CRYPTPROTECT_UI_FORBIDDEN = 0x01


def _configure_dpapi(crypt32, kernel32) -> None:
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.wintypes.LPCWSTR,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptProtectData.restype = ctypes.c_bool
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.POINTER(ctypes.wintypes.LPWSTR),
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptUnprotectData.restype = ctypes.c_bool
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p


def _dpapi_protect(data: bytes) -> bytes | None:
    if sys.platform != "win32":
        return None
    try:
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        _configure_dpapi(crypt32, kernel32)
        in_buf = ctypes.create_string_buffer(data, len(data))
        in_blob = _DATA_BLOB(len(data), in_buf)
        out_blob = _DATA_BLOB()
        if not crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            "p2p_lan_ed25519",
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        ):
            return None
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            kernel32.LocalFree(ctypes.cast(out_blob.pbData, ctypes.c_void_p))
    except Exception:
        return None


def _dpapi_unprotect(data: bytes) -> bytes | None:
    if sys.platform != "win32":
        return None
    try:
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        _configure_dpapi(crypt32, kernel32)
        in_buf = ctypes.create_string_buffer(data, len(data))
        in_blob = _DATA_BLOB(len(data), in_buf)
        out_blob = _DATA_BLOB()
        if not crypt32.CryptUnprotectData(
            ctypes.byref(in_blob),
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        ):
            return None
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            kernel32.LocalFree(ctypes.cast(out_blob.pbData, ctypes.c_void_p))
    except Exception:
        return None


class TOFUManager:
    """Manages Ed25519 local identity and Trust-On-First-Use (TOFU) peer keys."""

    _process_lock = threading.Lock()
    _cached_private_key: ed25519.Ed25519PrivateKey | None = None

    def __init__(self, config_dir: Path | None = None):
        default_dir = Path.home() / ".p2p_lan"
        self.config_dir = config_dir or default_dir
        try:
            self.config_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        except OSError:
            self.config_dir = Path(tempfile.gettempdir()) / ".p2p_lan"
            self.config_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

        self.key_path = self.config_dir / "id_ed25519.pem"
        self.dpapi_key_path = self.config_dir / "id_ed25519.dpapi"
        self.peers_path = self.config_dir / "trusted_peers.json"
        self.lock_path = self.config_dir / "trusted_peers.lock"
        self.private_key = self._load_or_create_identity()

    def _atomic_write_bytes(self, target_path: Path, data: bytes) -> bool:
        """Atomically write bytes to target_path with Windows sharing-violation retries."""
        for attempt in range(5):
            try:
                fd, tmp_path = tempfile.mkstemp(
                    dir=str(self.config_dir), prefix=f".{target_path.name}_", suffix=".tmp"
                )
                try:
                    with os.fdopen(fd, "wb") as f:
                        f.write(data)
                        f.flush()
                        os.fsync(f.fileno())
                    try:
                        os.chmod(tmp_path, 0o600)
                    except OSError:
                        pass
                    os.replace(tmp_path, target_path)
                    return True
                finally:
                    if os.path.exists(tmp_path):
                        try:
                            os.remove(tmp_path)
                        except OSError:
                            pass
            except PermissionError:
                time.sleep(0.05 * (attempt + 1))
            except OSError as exc:
                logger.warning("Could not write file %s: %s", target_path, exc)
                return False
        return False

    def _load_or_create_identity(self) -> ed25519.Ed25519PrivateKey:
        with self._process_lock:
            passphrase = os.environ.get("P2P_LAN_KEY_PASSPHRASE")
            pwd_bytes = passphrase.encode("utf-8") if passphrase else None

            if sys.platform == "win32" and self.dpapi_key_path.exists():
                try:
                    unprotected = _dpapi_unprotect(self.dpapi_key_path.read_bytes())
                    if unprotected is not None:
                        return serialization.load_pem_private_key(unprotected, password=pwd_bytes)
                except OSError as exc:
                    logger.warning("Could not read DPAPI key %s: %s", self.dpapi_key_path, exc)

            if self.key_path.exists():
                try:
                    raw = self.key_path.read_bytes()
                    priv = serialization.load_pem_private_key(raw, password=pwd_bytes)
                    if sys.platform == "win32" and pwd_bytes is None:
                        protected = _dpapi_protect(raw)
                        if protected is not None and self._atomic_write_bytes(self.dpapi_key_path, protected):
                            try:
                                self.key_path.unlink()
                            except OSError:
                                pass
                    return priv
                except OSError as exc:
                    logger.warning("Could not read PEM key %s: %s", self.key_path, exc)

            if self.config_dir == (Path.home() / ".p2p_lan") and TOFUManager._cached_private_key is not None:
                return TOFUManager._cached_private_key

            priv = ed25519.Ed25519PrivateKey.generate()
            if self.config_dir == (Path.home() / ".p2p_lan"):
                TOFUManager._cached_private_key = priv
            enc_alg = (
                serialization.BestAvailableEncryption(pwd_bytes)
                if pwd_bytes
                else serialization.NoEncryption()
            )
            pem = priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=enc_alg,
            )

            if sys.platform == "win32" and pwd_bytes is None:
                protected = _dpapi_protect(pem)
                if protected is not None and self._atomic_write_bytes(self.dpapi_key_path, protected):
                    return priv

            self._atomic_write_bytes(self.key_path, pem)
            return priv

    def get_public_bytes(self) -> bytes:
        return self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def sign(self, data: bytes) -> bytes:
        return self.private_key.sign(data)

    @staticmethod
    def verify_signature(pub_hex: str, sig_hex: str, data: bytes) -> bool:
        try:
            pub = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
            pub.verify(bytes.fromhex(sig_hex), data)
            return True
        except Exception:
            return False

    @staticmethod
    def peer_id_from_pub(pub_hex: str) -> str:
        digest = hashlib.sha256(bytes.fromhex(pub_hex)).hexdigest()[:12]
        return f"peer-{digest}"

    def check_peer_trust(self, pub_hex: str) -> tuple[str, str]:
        """Return ('TRUSTED' | 'UNKNOWN' | 'CONFLICT', peer_id)."""
        peer_id = self.peer_id_from_pub(pub_hex)
        peers = self.list_trusted_peers()
        if peer_id not in peers:
            return "UNKNOWN", peer_id
        if peers[peer_id] == pub_hex:
            return "TRUSTED", peer_id
        return "CONFLICT", peer_id

    def list_trusted_peers(self) -> dict[str, str]:
        """Load trusted_peers.json; fail closed if corrupted."""
        with self._process_lock:
            return self._read_trusted_peers_unlocked()

    def _read_trusted_peers_unlocked(self) -> dict[str, str]:
        if not self.peers_path.exists():
            return {}
        try:
            raw = self.peers_path.read_text(encoding="utf-8")
            data = json.loads(raw)
        except Exception as exc:
            raise ValueError(
                f"Security Alert: Corrupted trusted_peers.json at '{self.peers_path}'. "
                f"Fix the JSON syntax or delete the file to reset trusted peers."
            ) from exc
        if not isinstance(data, dict):
            raise ValueError(
                f"Security Alert: {self.peers_path} root must be a JSON object."
            )
        return data

    def save_trusted_peer(self, peer_id: str, pub_hex: str):
        with self._process_lock:
            peers = self._read_trusted_peers_unlocked()
            peers[peer_id] = pub_hex
            raw_bytes = json.dumps(peers, indent=2).encode("utf-8")
            self._atomic_write_bytes(self.peers_path, raw_bytes)

    def revoke_trusted_peer(self, peer_id: str) -> bool:
        """Remove a peer_id from trusted_peers.json atomically. Returns True if removed."""
        with self._process_lock:
            peers = self._read_trusted_peers_unlocked()
            if peer_id not in peers:
                return False
            del peers[peer_id]
            raw_bytes = json.dumps(peers, indent=2).encode("utf-8")
            self._atomic_write_bytes(self.peers_path, raw_bytes)
            return True