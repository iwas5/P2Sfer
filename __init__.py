"""P2P Zero-Trust LAN File & Folder Transfer Package (Protocol v2)."""

from .config import (
    __version__,
    PROTO_VERSION,
    APP_ID,
    DEFAULT_PORT,
    DISCOVERY_UDP_PORT,
    CHUNK_SIZE,
    MAX_FILE_SIZE,
)
from .security import (
    generate_pairing_code,
    normalize_pairing_code,
    validate_custom_code_strength,
    sanitize_component,
    strict_sanitize_filename,
    sanitize_manifest_relpath,
    validate_disk_and_bounds,
    RateLimiter,
    TOFUManager,
)
from .chunker import (
    compute_chunk_digest,
    compute_root_blake2b,
    ChunkCryptoProcessor,
    ResumeTracker,
)
from .protocol import (
    VirtualFolderStream,
    send_file_session,
    handle_receiver_session,
)
from .discovery import (
    get_local_lan_ip,
    discover_lan_peers,
    LANDiscoveryBeacon,
)

__all__ = [
    "__version__",
    "PROTO_VERSION",
    "APP_ID",
    "DEFAULT_PORT",
    "DISCOVERY_UDP_PORT",
    "CHUNK_SIZE",
    "MAX_FILE_SIZE",
    "generate_pairing_code",
    "normalize_pairing_code",
    "validate_custom_code_strength",
    "sanitize_component",
    "strict_sanitize_filename",
    "sanitize_manifest_relpath",
    "validate_disk_and_bounds",
    "RateLimiter",
    "TOFUManager",
    "compute_chunk_digest",
    "compute_root_blake2b",
    "ChunkCryptoProcessor",
    "ResumeTracker",
    "VirtualFolderStream",
    "send_file_session",
    "handle_receiver_session",
    "get_local_lan_ip",
    "discover_lan_peers",
    "LANDiscoveryBeacon",
]