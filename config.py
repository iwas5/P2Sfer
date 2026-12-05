"""Protocol v2 constants, security bounds, and configuration defaults."""

__version__ = "3.1.0"

PROTO_VERSION = 2
APP_ID = b"p2p-zero-trust-lan-v2"

DEFAULT_PORT = 9999
DISCOVERY_UDP_PORT = 9998
MDNS_SERVICE_TYPE = "_p2p-zerotrust._tcp.local."

# Optional built-in WAN Relay defaults for zero-config user experience
DEFAULT_RELAY_ADDR = ""       # e.g. "relay.yourdomain.com:8443"
DEFAULT_RELAY_TOKEN = ""      # nosec B105 - empty default placeholder
DEFAULT_RELAY_FP = ""         # Optional 64-hex SHA-256 TLS cert fingerprint
DEFAULT_RELAY_INSECURE = False

# Chunking & framing bounds
CHUNK_SIZE = 4 * 1024 * 1024  # 4 MiB
CHUNK_DIGEST_SIZE = 32
MAX_HANDSHAKE_SIZE = 64 * 1024  # 64 KiB hard cap on control/manifest frames
MAX_MANIFEST_BATCH_BYTES = 48 * 1024  # Safe serialized JSON batch budget (< 64 KiB)
MAX_ENCRYPTED_CHUNK_SIZE = CHUNK_SIZE + (64 * 1024) + CHUNK_DIGEST_SIZE + 16

# Policy & filesystem bounds
MAX_FILE_SIZE = 120 * 1024 * 1024 * 1024  # 120 GiB
SAFETY_DISK_BUFFER = 500 * 1024 * 1024  # 500 MiB free space margin
MAX_MANIFEST_FILES = 100_000
MAX_MANIFEST_DEPTH = 32
MAX_MANIFEST_PATH_LEN = 512
MAX_COMPONENT_BYTES = 255
WINDOWS_MAX_PATH = 260

# Concurrency, timeouts & rate limiting
PIPELINE_WORKERS = 4
PIPELINE_QUEUE_DEPTH = 6
SOCKET_BUFFER_SIZE = 8 * 1024 * 1024
SOCKET_TIMEOUT = 15.0
SAS_PROMPT_TIMEOUT = 120.0

MAX_CONCURRENT_HANDSHAKES = 4
MAX_FAILED_ATTEMPTS_PER_IP = 5
MAX_GLOBAL_FAILED_HANDSHAKES = 10
RATE_LIMIT_BLOCK_SECONDS = 60.0
FAILURE_BACKOFF_BASE = 0.5

# Packet types & sequence offsets
PKT_CONTROL = 1
PKT_CHUNK = 2
PKT_EOF = 3
PKT_MANIFEST = 4

# Step 2: Encrypted Chat & Live RTT Heartbeat packet types
MSG_CHAT = 0x20
MSG_PING = 0x21
MSG_PONG = 0x22
MAX_CHAT = 1024
MAX_CHAT_BYTES = MAX_CHAT  # 1 KiB UTF-8 limit
PING_INTERVAL_SECONDS = 3.0

CHUNK_SEQ_OFFSET = 100
EOF_SEQ_OFFSET = 200
MANIFEST_SEQ_OFFSET = 10_000_000
CHAT_SEQ_OFFSET = 1_000_000_000_000
PING_SEQ_OFFSET = 2_000_000_000_000

# Header: pkt_type (1B), seq_num (8B), is_compressed (1B), payload_len (4B) = 14 bytes
FRAME_HEADER_FORMAT = "!BQ?I"
FRAME_HEADER_SIZE = 14

SKIP_COMPRESSION_EXTENSIONS = {
    ".mp4", ".mkv", ".avi", ".mov", ".webm",
    ".zip", ".rar", ".7z", ".gz", ".bz2", ".xz", ".zst",
    ".jpg", ".jpeg", ".png", ".gif", ".webp",
    ".mp3", ".aac", ".ogg", ".flac",
    ".pdf", ".iso", ".dmg", ".cab",
}