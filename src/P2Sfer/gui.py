"""
P2P Zero-Trust File Transfer GUI (PySide6 + qasync Edition v3.0).

Architecture & Features:
- Unified Qt6 + asyncio event loop via `qasync.QEventLoop` (no background loop threads or polling queues).
- Instant Dark / Light Mode switching with persisted user preference.
- 100% English end-user interface with Progressive Disclosure (`Advanced` collapsible drawer).
- Native Drag & Drop support on outbound Send cards.
- Non-blocking SAS verification dialog backed by `asyncio.Future`.
- Collapsible right-side Encrypted Chat Hub (Standalone 5-Word E2EE Chat + In-Transfer Chat + Phone Portal).
- Full integration with Smart-WAN (LAN/IPv6/UPnP/Role-Reversal/Auto-Heal/4x Multi-Stream/Blind Relay)
  and Legacy WAN1 tickets.
"""

from __future__ import annotations

import asyncio
import base64
import inspect
import json
import logging
import os
import re
import socket
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Coroutine

import qasync
from PySide6.QtCore import QLocale, Qt, QTimer
from PySide6.QtGui import QColor, QDragEnterEvent, QDropEvent, QIcon, QPainter, QPixmap
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSplitter,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from .config import (
    DEFAULT_PORT,
    DISCOVERY_UDP_PORT,
    __version__,
)
from .discovery import LANDiscoveryBeacon, discover_lan_peers, get_local_lan_ip
from .protocol import handle_receiver_session, send_file_session
from .security import (
    RateLimiter,
    TOFUManager,
    _dpapi_protect,
    _dpapi_unprotect,
    generate_pairing_code,
    normalize_pairing_code,
)
from .signaling import WanTicket
from .relay import make_relay_config
from .smart_wan import (
    get_global_ipv6_list,
    get_lan_ipv4_list,
    smart_accept_receiver,
    smart_connect_sender,
)
from .wan_direct import RelayOptInConfig
from .wan_resilient import direct_receive_file, direct_send_file, direct_standalone_chat

try:
    from .wan import (
        extract_wan_candidates,
        probe_nat_profile,
        split_wan_ticket,
        wan_send_session,
    )
except ImportError:
    extract_wan_candidates = None
    probe_nat_profile = None
    split_wan_ticket = None
    wan_send_session = None


def _asset_path(name: str) -> Path:
    source_path = Path(__file__).resolve()
    roots = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        roots.append(Path(meipass))
    roots.extend((source_path.parents[1], source_path.parents[2]))
    candidates = [root / "assets" / name for root in roots]
    return next((candidate for candidate in candidates if candidate.is_file()), candidates[0])

try:
    from .web_portal import WebCompanionPortal
except ImportError:
    WebCompanionPortal = None

logger = logging.getLogger(__name__)


def format_friendly_path_badge(path_label: str, rtt_ms: float) -> str:
    """Translate internal transport labels into human-friendly status badges."""
    rtt_str = f"{rtt_ms:.0f} ms" if rtt_ms > 0 else ""
    if "LAN" in path_label:
        return f"Direct Local Network (Fastest) • {rtt_str}".strip(" •")
    if "IPv6" in path_label:
        return f"Direct Internet (IPv6) • {rtt_str}".strip(" •")
    if "UDP" in path_label or "PRASP" in path_label:
        return f"Direct Peer-to-Peer (No Relay) • {rtt_str}".strip(" •")
    if "Relay" in path_label:
        return f"Encrypted Relay Fallback • {rtt_str}".strip(" •")
    return f"Direct Connection • {rtt_str}".strip(" •")

_PROMPT_SAS_REGEX = re.compile(r"\[(\d{6})\]")
_SETTINGS_PATH = Path.home() / ".p2p_lan" / "wan_settings.json"


# ---------------------------------------------------------------------------
# Modern Dark & Light QSS Stylesheets
# ---------------------------------------------------------------------------

DARK_QSS = """
QMainWindow, QDialog {
    background-color: #0b1120;
    color: #f8fafc;
    font-family: "Segoe UI", -apple-system, BlinkMacSystemFont, Roboto, sans-serif;
    font-size: 13px;
}
QWidget {
    color: #f8fafc;
}
QFrame#HeaderBar {
    background-color: #0f172a;
    border-bottom: 1px solid #1e293b;
}
QFrame#ToolBarFrame {
    background-color: #0d1526;
    border-bottom: 1px solid #1e293b;
}
QFrame#SessionCardSend {
    background-color: #111c33;
    border: 1.5px solid #1d4ed8;
    border-radius: 12px;
}
QFrame#SessionCardReceive {
    background-color: #111c33;
    border: 1.5px solid #059669;
    border-radius: 12px;
}
QFrame#SessionCardActive {
    background-color: #152544;
    border: 2px solid #38bdf8;
    border-radius: 12px;
}
QFrame#AdvancedDrawer {
    background-color: #09101f;
    border: 1px solid #1e293b;
    border-radius: 8px;
}
QFrame#ChatHubFrame {
    background-color: #0f172a;
    border: 1.5px solid #1e293b;
    border-radius: 12px;
}
QFrame#SubPanel {
    background-color: #09101f;
    border: 1px solid #1e293b;
    border-radius: 8px;
}
QScrollArea {
    background-color: transparent;
    border: none;
}
QWidget#ScrollContainer {
    background-color: transparent;
}
QLabel#HeaderTitle {
    font-size: 18px;
    font-weight: 700;
    color: #f8fafc;
}
QLabel#HeaderSub {
    font-size: 12px;
    color: #94a3b8;
    font-family: "Consolas", monospace;
}
QLabel#MutedLabel {
    color: #94a3b8;
    font-size: 12px;
}
QLabel#CardTitle {
    font-size: 14px;
    font-weight: 700;
    color: #f8fafc;
}
QLabel#BadgeNeutral {
    background-color: #1e293b;
    color: #38bdf8;
    border-radius: 6px;
    padding: 3px 8px;
    font-family: "Consolas", monospace;
    font-size: 11px;
    font-weight: 700;
}
QLabel#BadgeSuccess {
    background-color: #064e3b;
    color: #6ee7b7;
    border-radius: 6px;
    padding: 3px 8px;
    font-family: "Consolas", monospace;
    font-size: 11px;
    font-weight: 700;
}
QLabel#BadgeWarning {
    background-color: #451a03;
    color: #fcd34d;
    border-radius: 6px;
    padding: 3px 8px;
    font-family: "Consolas", monospace;
    font-size: 11px;
    font-weight: 700;
}
QLineEdit, QComboBox {
    background-color: #090f1d;
    color: #f8fafc;
    border: 1px solid #334155;
    border-radius: 7px;
    padding: 6px 10px;
    selection-background-color: #2563eb;
}
QLineEdit:focus, QComboBox:focus {
    border: 1.5px solid #38bdf8;
}
QLineEdit:disabled, QComboBox:disabled {
    background-color: #0f172a;
    color: #64748b;
    border-color: #1e293b;
}
QLineEdit#CodeField {
    font-family: "Consolas", monospace;
    font-size: 13px;
    font-weight: 700;
}
QTextEdit {
    background-color: #060a14;
    color: #e2e8f0;
    border: 1px solid #1e293b;
    border-radius: 8px;
    padding: 8px;
    font-family: "Consolas", monospace;
    font-size: 12px;
}
QPushButton {
    background-color: #1e293b;
    color: #f8fafc;
    border: 1px solid #334155;
    border-radius: 7px;
    padding: 6px 12px;
    font-weight: 600;
}
QPushButton:hover {
    background-color: #334155;
}
QPushButton:pressed {
    background-color: #475569;
}
QPushButton:disabled {
    background-color: #0f172a;
    color: #475569;
    border-color: #1e293b;
}
QPushButton#PrimarySendBtn {
    background-color: #2563eb;
    border: 1px solid #3b82f6;
    color: #ffffff;
    font-weight: 700;
}
QPushButton#PrimarySendBtn:hover {
    background-color: #1d4ed8;
}
QPushButton#PrimaryRecvBtn {
    background-color: #059669;
    border: 1px solid #10b981;
    color: #ffffff;
    font-weight: 700;
}
QPushButton#PrimaryRecvBtn:hover {
    background-color: #047857;
}
QPushButton#AccentBtn {
    background-color: #0284c7;
    border: 1px solid #0ea5e9;
    color: #ffffff;
    font-weight: 700;
}
QPushButton#AccentBtn:hover {
    background-color: #0369a1;
}
QPushButton#PurpleBtn {
    background-color: #7c3aed;
    border: 1px solid #8b5cf6;
    color: #ffffff;
    font-weight: 700;
}
QPushButton#PurpleBtn:hover {
    background-color: #6d28d9;
}
QPushButton#DangerBtn {
    background-color: #dc2626;
    border: 1px solid #ef4444;
    color: #ffffff;
    font-weight: 700;
}
QPushButton#DangerBtn:hover {
    background-color: #b91c1c;
}
QPushButton#WarningBtn {
    background-color: #d97706;
    border: 1px solid #f59e0b;
    color: #ffffff;
    font-weight: 700;
}
QProgressBar {
    background-color: #090f1d;
    border: 1px solid #1e293b;
    border-radius: 6px;
    height: 14px;
    text-align: center;
    color: #f8fafc;
    font-size: 11px;
    font-weight: 700;
}
QProgressBar::chunk {
    background-color: #38bdf8;
    border-radius: 5px;
}
QCheckBox {
    spacing: 6px;
    color: #cbd5e1;
}
QSplitter::handle {
    background-color: #1e293b;
    width: 3px;
}
"""

LIGHT_QSS = """
QMainWindow, QDialog {
    background-color: #f1f5f9;
    color: #0f172a;
    font-family: "Segoe UI", -apple-system, BlinkMacSystemFont, Roboto, sans-serif;
    font-size: 13px;
}
QWidget {
    color: #0f172a;
}
QFrame#HeaderBar {
    background-color: #ffffff;
    border-bottom: 1px solid #cbd5e1;
}
QFrame#ToolBarFrame {
    background-color: #f8fafc;
    border-bottom: 1px solid #cbd5e1;
}
QFrame#SessionCardSend {
    background-color: #ffffff;
    border: 1.5px solid #2563eb;
    border-radius: 12px;
}
QFrame#SessionCardReceive {
    background-color: #ffffff;
    border: 1.5px solid #059669;
    border-radius: 12px;
}
QFrame#SessionCardActive {
    background-color: #f0f9ff;
    border: 2px solid #0284c7;
    border-radius: 12px;
}
QFrame#AdvancedDrawer {
    background-color: #f8fafc;
    border: 1px solid #cbd5e1;
    border-radius: 8px;
}
QFrame#ChatHubFrame {
    background-color: #ffffff;
    border: 1.5px solid #cbd5e1;
    border-radius: 12px;
}
QFrame#SubPanel {
    background-color: #f8fafc;
    border: 1px solid #cbd5e1;
    border-radius: 8px;
}
QScrollArea {
    background-color: transparent;
    border: none;
}
QWidget#ScrollContainer {
    background-color: transparent;
}
QLabel#HeaderTitle {
    font-size: 18px;
    font-weight: 700;
    color: #0f172a;
}
QLabel#HeaderSub {
    font-size: 12px;
    color: #475569;
    font-family: "Consolas", monospace;
}
QLabel#MutedLabel {
    color: #475569;
    font-size: 12px;
}
QLabel#CardTitle {
    font-size: 14px;
    font-weight: 700;
    color: #0f172a;
}
QLabel#BadgeNeutral {
    background-color: #e0f2fe;
    color: #0369a1;
    border-radius: 6px;
    padding: 3px 8px;
    font-family: "Consolas", monospace;
    font-size: 11px;
    font-weight: 700;
}
QLabel#BadgeSuccess {
    background-color: #dcfce7;
    color: #15803d;
    border-radius: 6px;
    padding: 3px 8px;
    font-family: "Consolas", monospace;
    font-size: 11px;
    font-weight: 700;
}
QLabel#BadgeWarning {
    background-color: #fef3c7;
    color: #b45309;
    border-radius: 6px;
    padding: 3px 8px;
    font-family: "Consolas", monospace;
    font-size: 11px;
    font-weight: 700;
}
QLineEdit, QComboBox {
    background-color: #ffffff;
    color: #0f172a;
    border: 1px solid #cbd5e1;
    border-radius: 7px;
    padding: 6px 10px;
    selection-background-color: #2563eb;
    selection-color: #ffffff;
}
QLineEdit:focus, QComboBox:focus {
    border: 1.5px solid #0284c7;
}
QLineEdit:disabled, QComboBox:disabled {
    background-color: #f1f5f9;
    color: #94a3b8;
    border-color: #e2e8f0;
}
QLineEdit#CodeField {
    font-family: "Consolas", monospace;
    font-size: 13px;
    font-weight: 700;
}
QTextEdit {
    background-color: #f8fafc;
    color: #0f172a;
    border: 1px solid #cbd5e1;
    border-radius: 8px;
    padding: 8px;
    font-family: "Consolas", monospace;
    font-size: 12px;
}
QPushButton {
    background-color: #ffffff;
    color: #0f172a;
    border: 1px solid #cbd5e1;
    border-radius: 7px;
    padding: 6px 12px;
    font-weight: 600;
}
QPushButton:hover {
    background-color: #e2e8f0;
}
QPushButton:pressed {
    background-color: #cbd5e1;
}
QPushButton:disabled {
    background-color: #f1f5f9;
    color: #94a3b8;
    border-color: #e2e8f0;
}
QPushButton#PrimarySendBtn {
    background-color: #2563eb;
    border: 1px solid #1d4ed8;
    color: #ffffff;
    font-weight: 700;
}
QPushButton#PrimarySendBtn:hover {
    background-color: #1d4ed8;
}
QPushButton#PrimaryRecvBtn {
    background-color: #059669;
    border: 1px solid #047857;
    color: #ffffff;
    font-weight: 700;
}
QPushButton#PrimaryRecvBtn:hover {
    background-color: #047857;
}
QPushButton#AccentBtn {
    background-color: #0284c7;
    border: 1px solid #0369a1;
    color: #ffffff;
    font-weight: 700;
}
QPushButton#AccentBtn:hover {
    background-color: #0369a1;
}
QPushButton#PurpleBtn {
    background-color: #7c3aed;
    border: 1px solid #6d28d9;
    color: #ffffff;
    font-weight: 700;
}
QPushButton#PurpleBtn:hover {
    background-color: #6d28d9;
}
QPushButton#DangerBtn {
    background-color: #dc2626;
    border: 1px solid #b91c1c;
    color: #ffffff;
    font-weight: 700;
}
QPushButton#DangerBtn:hover {
    background-color: #b91c1c;
}
QPushButton#WarningBtn {
    background-color: #d97706;
    border: 1px solid #b45309;
    color: #ffffff;
    font-weight: 700;
}
QProgressBar {
    background-color: #e2e8f0;
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    height: 14px;
    text-align: center;
    color: #0f172a;
    font-size: 11px;
    font-weight: 700;
}
QProgressBar::chunk {
    background-color: #0284c7;
    border-radius: 5px;
}
QCheckBox {
    spacing: 6px;
    color: #334155;
}
QSplitter::handle {
    background-color: #cbd5e1;
    width: 3px;
}
"""


def _default_downloads_dir() -> str:
    """Return a safe absolute user Downloads directory (works reliably in packaged .exe)."""
    base = Path.home() / "Downloads" / "P2P_Transfers"
    try:
        base.mkdir(parents=True, exist_ok=True)
        return str(base)
    except OSError:
        fallback = Path.home() / "P2P_Transfers"
        fallback.mkdir(parents=True, exist_ok=True)
        return str(fallback)


def _find_free_port(preferred: int = DEFAULT_PORT) -> int:
    """Return `preferred` if available on localhost, else find the next free TCP port."""
    for candidate in range(preferred, preferred + 50):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", candidate))
                return candidate
            except OSError:
                continue
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _repolish(widget: QWidget) -> None:
    """Force Qt to re-evaluate stylesheet rules after changing objectName dynamically."""
    style = widget.style()
    if style is not None:
        style.unpolish(widget)
        style.polish(widget)
    widget.update()


def _make_qr_pixmap(data: str, box_size: int = 5) -> QPixmap | None:
    """Render a crisp QR code natively onto a QPixmap using pure-Python `segno`."""
    try:
        import segno
    except ImportError:
        return None
    qr = segno.make(data, error="m")
    matrix = qr.matrix
    quiet = 2
    dim = (len(matrix) + quiet * 2) * box_size
    pix = QPixmap(dim, dim)
    pix.fill(QColor("#ffffff"))
    painter = QPainter(pix)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor("#0f172a"))
    for r, row in enumerate(matrix):
        for c, val in enumerate(row):
            if val:
                painter.drawRect(
                    (c + quiet) * box_size,
                    (r + quiet) * box_size,
                    box_size,
                    box_size,
                )
    painter.end()
    return pix


def _humanize_error(exc: BaseException) -> str:
    """Translate low-level Python/network exceptions into clear, actionable messages."""
    raw = str(exc).strip()
    low = raw.lower()
    if isinstance(exc, MemoryError) or "disk space" in low:
        return "Not enough free disk space in the destination folder."
    if isinstance(exc, PermissionError):
        if "conflict" in low or "tofu" in low:
            return "Security Alert: Peer device key changed! Remove it in 'Trusted Devices' if expected."
        if "sas" in low:
            return "Transfer cancelled: Security code (SAS) was not confirmed."
        if "pairing code" in low or "handshake" in low or "rejected" in low:
            return "Connection rejected: Check that both devices entered the exact same 5-word code."
        return f"Access denied: {raw}"
    if isinstance(exc, ConnectionRefusedError):
        return (
            "Connection refused: Ensure the receiver clicked 'Start Receiving' and Windows Firewall "
            "allows incoming connections (check 'Network & Relay -> Firewall Help')."
        )
    if "direct p2p connection failed" in low:
        return (
            "Could not connect directly. Check that both devices are online, or configure an optional "
            "relay in Network & Relay settings."
        )
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
        return (
            "Connection timed out: Check that both devices have internet/Wi-Fi and use the same 5-word code. "
            "If on Public Wi-Fi, allow the app in Windows Firewall."
        )
    if isinstance(exc, (asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError)):
        return "Connection was interrupted by the remote device or network."
    if isinstance(exc, FileNotFoundError):
        return f"Selected file or folder no longer exists: {raw}"
    return f"{raw}" if raw else type(exc).__name__


class _QtProgressAdapter:
    """
    Universal progress adapter compatible with both `progress_callback(done, total)`
    and `progress_factory(total=..., unit=...)`.
    Runs directly on the unified qasync Qt/asyncio event loop.
    """

    def __init__(self, card: "SessionCard", total: int = 0):
        self.card = card
        self.total = max(int(total), 0)
        self.n = 0
        self._start_t = time.monotonic()
        self._last_ui_t = 0.0

    def __call__(self, done_bytes: int, total_bytes: int) -> None:
        self.total = max(int(total_bytes), 1)
        self.n = int(done_bytes)
        self._emit(force=(self.n >= self.total))

    def update(self, delta: int = 1) -> None:
        self.n += int(delta)
        self._emit(force=(self.total > 0 and self.n >= self.total))

    def close(self) -> None:
        self._emit(force=True)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

    def _emit(self, force: bool = False) -> None:
        now = time.monotonic()
        if not force and (now - self._last_ui_t) < 0.08:
            return
        self._last_ui_t = now
        elapsed = max(now - self._start_t, 0.001)
        speed_mbps = (self.n / (1024 * 1024)) / elapsed
        frac = min(max(self.n / self.total, 0.0), 1.0) if self.total > 0 else 0.0
        rem_bytes = max(self.total - self.n, 0)
        eta_s = (rem_bytes / (speed_mbps * 1024 * 1024)) if speed_mbps > 0.01 else 0.0
        self.card.update_progress_ui(frac, self.n, self.total, speed_mbps, eta_s)


# ---------------------------------------------------------------------------
# Unified Right-Side Encrypted Chat Hub (Native qasync)
# ---------------------------------------------------------------------------

class EncryptedChatHub(QFrame):
    """
    Dedicated right-side Encrypted Chat & Live RTT Telemetry panel.
    Collapsed by default so first-time users see a clean transfer workspace.
    """

    def __init__(self, app: "P2PPrivacyApp"):
        super().__init__()
        self.app = app
        self.setObjectName("ChatHubFrame")
        self.setMinimumWidth(340)
        self.setMaximumWidth(460)

        self._channels: dict[str, dict[str, Any]] = {}
        self._messages: dict[str, list[tuple[str, str, str]]] = {
            "Standalone Chat": [],
            "Phone Portal": [],
        }
        self._unread: dict[str, int] = {}
        self._active_channel = "Standalone Chat"

        self._sa_running = False
        self._sa_stop_requested = False
        self._sa_task: asyncio.Task | None = None
        self._sa_active_ticket: str | None = None

        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(12, 12, 12, 12)
        root.setSpacing(8)

        # Header
        hdr = QHBoxLayout()
        title = QLabel("Encrypted Chat Hub")
        title.setObjectName("CardTitle")
        hdr.addWidget(title)
        hdr.addStretch()
        self.unread_lbl = QLabel("")
        self.unread_lbl.setObjectName("BadgeWarning")
        self.unread_lbl.hide()
        hdr.addWidget(self.unread_lbl)
        root.addLayout(hdr)

        # Channel Selector + Actions
        ch_row = QHBoxLayout()
        ch_row.addWidget(QLabel("Channel:"))
        self.channel_combo = QComboBox()
        self.channel_combo.addItems(["Standalone Chat", "Phone Portal"])
        self.channel_combo.currentTextChanged.connect(self._on_channel_changed)
        ch_row.addWidget(self.channel_combo, 1)

        btn_copy_log = QPushButton("Copy Log")
        btn_copy_log.clicked.connect(self._copy_current_transcript)
        ch_row.addWidget(btn_copy_log)

        btn_clear = QPushButton("Clear")
        btn_clear.clicked.connect(self._clear_current_chat)
        ch_row.addWidget(btn_clear)
        root.addLayout(ch_row)

        # Status / RTT Telemetry
        self.telemetry_lbl = QLabel("Offline - Connect a session or use Host/Join below")
        self.telemetry_lbl.setObjectName("MutedLabel")
        self.telemetry_lbl.setWordWrap(True)
        root.addWidget(self.telemetry_lbl)

        # Standalone 5-Word Connector
        self.sa_panel = QFrame()
        self.sa_panel.setObjectName("SubPanel")
        sa_lay = QVBoxLayout(self.sa_panel)
        sa_lay.setContentsMargins(10, 8, 10, 8)
        sa_lay.setSpacing(6)

        sa_top = QHBoxLayout()
        sa_top.addWidget(QLabel("Chat Code / Ticket:"))
        sa_top.addStretch()
        for label_txt, handler in (
            ("New", self._sa_new_code),
            ("Copy", self._sa_copy_code),
            ("Paste", self._sa_paste_code),
        ):
            b = QPushButton(label_txt)
            b.clicked.connect(handler)
            sa_top.addWidget(b)
        sa_lay.addLayout(sa_top)

        self.sa_code_input = QLineEdit(generate_pairing_code())
        self.sa_code_input.setObjectName("CodeField")
        self.sa_code_input.setPlaceholderText("5-word code or Host's private Chat Ticket...")
        sa_lay.addWidget(self.sa_code_input)

        sa_btns = QHBoxLayout()
        self.sa_host_btn = QPushButton("Host Chat")
        self.sa_host_btn.setObjectName("PrimaryRecvBtn")
        self.sa_host_btn.clicked.connect(lambda: self._start_standalone_chat(is_sender=False))
        sa_btns.addWidget(self.sa_host_btn, 1)

        self.sa_join_btn = QPushButton("Join Chat")
        self.sa_join_btn.setObjectName("PrimarySendBtn")
        self.sa_join_btn.clicked.connect(lambda: self._start_standalone_chat(is_sender=True))
        sa_btns.addWidget(self.sa_join_btn, 1)
        sa_lay.addLayout(sa_btns)

        root.addWidget(self.sa_panel)

        # Transcript Box
        self.chat_box = QTextEdit()
        self.chat_box.setReadOnly(True)
        root.addWidget(self.chat_box, 1)

        # Quick Reply Bar
        quick_row = QHBoxLayout()
        for label_txt, msg_txt in (
            ("Hello", "Hello! Ready to transfer?"),
            ("Ready", "Ready on my end - send when ready!"),
            ("Fast!", "Transfer speed looks great!"),
            ("Thanks", "Got the files, verified 100%!"),
        ):
            qb = QPushButton(label_txt)
            qb.clicked.connect(lambda _checked=False, m=msg_txt: self._send_quick_text(m))
            quick_row.addWidget(qb)
        root.addLayout(quick_row)

        # Composer
        comp_row = QHBoxLayout()
        self.msg_input = QLineEdit()
        self.msg_input.setPlaceholderText("Type an encrypted message (Enter to send)...")
        self.msg_input.returnPressed.connect(self._send_current_message)
        comp_row.addWidget(self.msg_input, 1)

        self.send_btn = QPushButton("Send")
        self.send_btn.setObjectName("AccentBtn")
        self.send_btn.clicked.connect(self._send_current_message)
        comp_row.addWidget(self.send_btn)
        root.addLayout(comp_row)

        self._append_system_message(
            "Standalone Chat",
            "Welcome to the Zero-Trust Chat Hub.\n"
            "- Standalone Chat: Share the 5-word code above; one peer clicks 'Host Chat' and the other clicks 'Join Chat'.\n"
            "- In-Transfer Chat: Any active Send/Receive session automatically routes encrypted messages & live RTT here.",
        )
        self._append_system_message(
            "Phone Portal",
            "Private PC <-> Phone Chat Channel.\n"
            "Click 'Phone Portal' in the top toolbar to explicitly start the local HTTPS phone server.",
        )

    def ensure_channel(self, channel_name: str, select: bool = False) -> None:
        if channel_name not in self._messages:
            self._messages[channel_name] = []
            self.channel_combo.addItem(channel_name)
        if select:
            self.select_channel(channel_name)

    def remove_channel(self, channel_name: str) -> None:
        if channel_name in ("Standalone Chat", "Phone Portal"):
            return
        self._channels.pop(channel_name, None)
        self._messages.pop(channel_name, None)
        self._unread.pop(channel_name, None)
        idx = self.channel_combo.findText(channel_name)
        if idx >= 0:
            self.channel_combo.removeItem(idx)
        if self._active_channel == channel_name:
            self.select_channel("Standalone Chat")

    def select_channel(self, channel_name: str) -> None:
        self.ensure_channel(channel_name)
        self._active_channel = channel_name
        self.channel_combo.blockSignals(True)
        self.channel_combo.setCurrentText(channel_name)
        self.channel_combo.blockSignals(False)
        self._unread[channel_name] = 0
        self._update_unread_badge()
        self.sa_panel.setVisible(channel_name == "Standalone Chat")
        self._refresh_transcript_view()
        self._refresh_telemetry_view()

    def _on_channel_changed(self, choice: str) -> None:
        if choice:
            self.select_channel(choice)

    def bind_live_session(
        self,
        channel_name: str,
        send_text_coro: Callable[[str], Coroutine[Any, Any, None]],
        path_label: str,
        auto_select: bool = False,
    ) -> None:
        self.ensure_channel(channel_name, select=auto_select)
        self._channels[channel_name] = {
            "send_coro": send_text_coro,
            "path": path_label,
            "status": f"Connected via {path_label}",
        }
        self._append_system_message(channel_name, f"E2EE Chat active over {path_label}")
        if self._active_channel == channel_name:
            self._refresh_telemetry_view()

    def unbind_live_session(self, channel_name: str, reason: str = "Session closed") -> None:
        if channel_name in self._channels:
            self._channels.pop(channel_name, None)
            self._append_system_message(channel_name, reason)
        if self._active_channel == channel_name:
            self._refresh_telemetry_view()

    def update_channel_status(self, channel_name: str, status_text: str) -> None:
        info = self._channels.get(channel_name)
        if info is not None:
            info["status"] = status_text
        if self._active_channel == channel_name:
            self._refresh_telemetry_view()

    def receive_peer_message(
        self, channel_name: str, text: str, sender_label: str = "Peer"
    ) -> None:
        self.ensure_channel(channel_name)
        ts = datetime.now().strftime("%H:%M:%S")
        self._messages[channel_name].append((ts, sender_label, text))

        # Mirror remote PC replies to the Phone Portal when P2P Bridge is enabled
        portal = self.app._phone_portal
        if (
            portal is not None
            and self.app._phone_bridge_enabled
            and channel_name != "Phone Portal"
            and sender_label not in ("Phone", "System")
        ):
            portal.post_channel_message(channel_name, text, sender=f"Remote PC ({channel_name})")

        if self._active_channel != channel_name or not self.isVisible():
            self._unread[channel_name] = self._unread.get(channel_name, 0) + 1
            self._update_unread_badge()
        if self._active_channel == channel_name:
            self._refresh_transcript_view()

    def _append_system_message(self, channel_name: str, text: str) -> None:
        self.ensure_channel(channel_name)
        ts = datetime.now().strftime("%H:%M:%S")
        self._messages[channel_name].append((ts, "System", text))
        if self._active_channel == channel_name:
            self._refresh_transcript_view()

    def total_unread_count(self) -> int:
        return sum(self._unread.values())

    def _update_unread_badge(self) -> None:
        other_unread = sum(v for k, v in self._unread.items() if k != self._active_channel)
        if other_unread > 0:
            self.unread_lbl.setText(f"{other_unread} unread")
            self.unread_lbl.show()
        else:
            self.unread_lbl.hide()
        self.app.update_chat_toggle_badge()

    def _refresh_telemetry_view(self) -> None:
        if self._active_channel == "Phone Portal":
            portal = self.app._phone_portal
            if portal is not None:
                self.telemetry_lbl.setText(f"HTTPS Phone Portal Active: {portal.url}")
            else:
                self.telemetry_lbl.setText("Phone Portal offline - click 'Phone Portal' in the toolbar to start.")
            return

        info = self._channels.get(self._active_channel)
        if info:
            self.telemetry_lbl.setText(f"Online - {info['status']}")
        else:
            self.telemetry_lbl.setText(
                f"[{self._active_channel}] Offline - connect a transfer card or use Host/Join."
            )

    def _refresh_transcript_view(self) -> None:
        lines = []
        for ts, sender, body in self._messages.get(self._active_channel, []):
            if sender == "System":
                lines.append(f"[{ts}] {body}")
            elif sender == "You":
                lines.append(f"[{ts}] You  > {body}")
            else:
                lines.append(f"[{ts}] {sender} < {body}")
        self.chat_box.setPlainText("\n".join(lines))
        sb = self.chat_box.verticalScrollBar()
        if sb is not None:
            sb.setValue(sb.maximum())
    def get_connected_peers_snapshot(self) -> list[dict[str, Any]]:
        """Return active & known P2P computer channels so the Phone Portal can display them."""
        out: list[dict[str, Any]] = []
        for ch_name in self._messages.keys():
            if ch_name == "Phone Portal":
                continue
            info = self._channels.get(ch_name)
            out.append(
                {
                    "channel": ch_name,
                    "online": info is not None,
                    "status": info["status"] if info else "Standby (Not Connected)",
                }
            )
        return out
    def handle_phone_bridged_message(self, raw_channel: str, text: str) -> None:
        """Route a message sent from the phone to Host PC or a connected remote P2P PC."""
        if raw_channel in ("private", "Phone Portal"):
            self.receive_peer_message("Phone Portal", text, sender_label="Phone")
            return

        target_ch = "Standalone Chat" if raw_channel == "general" else raw_channel
        self.receive_peer_message(target_ch, text, sender_label="Phone")

        if not self.app._phone_bridge_enabled:
            portal = self.app._phone_portal
            if portal is not None:
                portal.post_channel_message(
                    raw_channel,
                    "P2P Bridge is disabled on the Host PC. Enable it in Phone Portal settings to forward messages to remote PCs.",
                    sender="System",
                )
            return

        info = self._channels.get(target_ch)
        if info is not None:
            self.app.spawn_task(info["send_coro"](f"[Phone] {text}"))
        else:
            portal = self.app._phone_portal
            if portal is not None:
                portal.post_channel_message(
                    raw_channel,
                    f"Channel '{target_ch}' is currently offline on Host PC (message saved locally).",
                    sender="System",
                )
    def _clear_current_chat(self) -> None:
        self._messages[self._active_channel] = []
        self._refresh_transcript_view()

    def _copy_current_transcript(self) -> None:
        lines = [
            f"[{ts}] {sender}: {body}"
            for ts, sender, body in self._messages.get(self._active_channel, [])
        ]
        if not lines:
            return
        QApplication.clipboard().setText("\n".join(lines))
        self._append_system_message(self._active_channel, "Copied chat log to clipboard.")

    def _send_quick_text(self, text: str) -> None:
        self.msg_input.setText(text)
        self._send_current_message()

    def _send_current_message(self) -> None:
        text = self.msg_input.text().strip()
        if not text:
            return

        portal = self.app._phone_portal
        if self._active_channel == "Phone Portal":
            if portal is None:
                self._append_system_message(
                    "Phone Portal",
                    "Phone Portal is not running. Click 'Phone Portal' in the toolbar to start it explicitly.",
                )
                return
            self.msg_input.clear()
            ts = datetime.now().strftime("%H:%M:%S")
            self._messages["Phone Portal"].append((ts, "You", text))
            self._refresh_transcript_view()
            portal.post_channel_message("private", text, sender="Host PC")
            return

        info = self._channels.get(self._active_channel)
        if not info:
            self._append_system_message(
                self._active_channel,
                "Not connected yet. Host/Join a 5-word chat or start a transfer session first.",
            )
            return

        self.msg_input.clear()
        ts = datetime.now().strftime("%H:%M:%S")
        self._messages[self._active_channel].append((ts, "You", text))
        self._refresh_transcript_view()

        # Mirror Host PC messages on P2P channels to Phone Portal so the phone sees full context
        if portal is not None and self.app._phone_bridge_enabled:
            portal.post_channel_message(self._active_channel, text, sender="Host PC")

        send_coro = info["send_coro"]
        self.app.spawn_task(send_coro(text))

    def _sa_new_code(self) -> None:
        if not self._sa_running:
            self._sa_active_ticket = None
            self.sa_code_input.setText(generate_pairing_code())

    def _sa_copy_code(self) -> None:
        val = self._sa_active_ticket or self.sa_code_input.text().strip()
        if val:
            QApplication.clipboard().setText(val)
            label = "Chat Ticket" if ":" in val else "code"
            self._append_system_message("Standalone Chat", f"Copied {label} to clipboard.")

    def _sa_paste_code(self) -> None:
        if self._sa_running:
            return
        clip = QApplication.clipboard().text().strip()
        if clip:
            self._sa_active_ticket = None
            self.sa_code_input.setText(clip)
            label = "Chat Ticket" if ":" in clip else "chat code"
            self._append_system_message("Standalone Chat", f"Pasted {label} from clipboard.")
        else:
            self._append_system_message("Standalone Chat", "Clipboard is empty.")

    def _start_standalone_chat(self, is_sender: bool) -> None:
        if self._sa_running:
            self.stop_standalone_chat()
            return

        raw_text = self.sa_code_input.text().strip()
        if not raw_text:
            self._append_system_message(
                "Standalone Chat", "Enter a 5-word code or paste a Chat Ticket first."
            )
            return

        direct_ticket: WanTicket | None = None
        legacy_code: str | None = None

        if not is_sender:
            try:
                direct_ticket = WanTicket.parse(raw_text)
            except ValueError:
                code = normalize_pairing_code(raw_text)
                if not code:
                    self._append_system_message("Standalone Chat", "Enter a valid 5-word code first.")
                    return
                direct_ticket = WanTicket.generate(code)

            encoded = direct_ticket.encode()
            self._sa_active_ticket = encoded
            self.sa_code_input.setText(encoded)
            QApplication.clipboard().setText(encoded)
            self._append_system_message(
                "Standalone Chat",
                "[Host] Private Chat Ticket copied to clipboard! Share it with your friend so they can click Paste -> Join Chat.",
            )
        else:
            try:
                direct_ticket = WanTicket.parse(raw_text)
            except ValueError:
                legacy_code = normalize_pairing_code(raw_text)
                if not legacy_code:
                    self._append_system_message(
                        "Standalone Chat", "Paste your friend's Chat Ticket or enter a 5-word code."
                    )
                    return

        self._sa_running = True
        self._sa_stop_requested = False
        self.sa_code_input.setEnabled(False)
        if is_sender:
            self.sa_join_btn.setText("Disconnect")
            self.sa_join_btn.setObjectName("DangerBtn")
            _repolish(self.sa_join_btn)
            self.sa_host_btn.setEnabled(False)
        else:
            self.sa_host_btn.setText("Stop Host")
            self.sa_host_btn.setObjectName("DangerBtn")
            _repolish(self.sa_host_btn)
            self.sa_join_btn.setEnabled(False)

        self._sa_task = self.app.spawn_task(
            self._standalone_chat_coro(direct_ticket, legacy_code, is_sender)
        )

    def stop_standalone_chat(self) -> None:
        self._sa_stop_requested = True
        if self._sa_task is not None and not self._sa_task.done():
            self._sa_task.cancel()

    def _reset_sa_buttons(self) -> None:
        self._sa_running = False
        self._sa_active_ticket = None
        self.sa_code_input.setEnabled(True)
        self.sa_host_btn.setEnabled(True)
        self.sa_host_btn.setText("Host Chat")
        self.sa_host_btn.setObjectName("PrimaryRecvBtn")
        _repolish(self.sa_host_btn)

        self.sa_join_btn.setEnabled(True)
        self.sa_join_btn.setText("Join Chat")
        self.sa_join_btn.setObjectName("PrimarySendBtn")
        _repolish(self.sa_join_btn)

    async def _standalone_sas_prompt(
        self, sas_pin: str, peer_id: str | None = None
    ) -> bool:
        fut: asyncio.Future[bool] = asyncio.get_running_loop().create_future()
        msg = QMessageBox(self)
        msg.setWindowTitle("Confirm Chat Security Code")
        msg.setIcon(QMessageBox.Icon.Question)
        peer_txt = f"Device ID: {peer_id}" if peer_id else "New chat peer"
        msg.setText(
            f"Verify Your Friend's Device\n\n"
            f"Security Code:   [  {sas_pin}  ]\n"
            f"{peer_txt}\n\n"
            f"Does your friend's screen show [ {sas_pin} ]?"
        )
        msg.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        msg.setDefaultButton(QMessageBox.StandardButton.Yes)
        msg.setWindowModality(Qt.WindowModality.WindowModal)

        def _on_finished(result: int) -> None:
            if not fut.done():
                fut.set_result(result == int(QMessageBox.StandardButton.Yes))

        msg.finished.connect(_on_finished)
        msg.open()
        try:
            return await fut
        except asyncio.CancelledError:
            msg.close()
            raise

    async def _standalone_chat_coro(
        self,
        direct_ticket: WanTicket | None,
        legacy_code: str | None,
        is_sender: bool,
    ) -> None:
        relay_cfg = self.app.get_active_relay_config()
        stop_ev = asyncio.Event()
        try:
            if direct_ticket is not None:
                direct_relay_opt = self.app.get_direct_relay_opt_in(relay_cfg)
                await direct_standalone_chat(
                    direct_ticket,
                    is_host=not is_sender,
                    save_dir=_default_downloads_dir(),
                    auto_confirm_sas=False,
                    stop_event=stop_ev,
                    on_sas_prompt=self._standalone_sas_prompt,
                    on_chat_message=lambda txt: self.receive_peer_message("Standalone Chat", txt),
                    on_chat_status=lambda st: self.update_channel_status("Standalone Chat", st),
                    on_chat_ready=lambda cs: self.bind_live_session(
                        "Standalone Chat",
                        cs.send_chat,
                        format_friendly_path_badge(getattr(cs, "path", "Direct-WAN"), 0.0),
                        auto_select=True,
                    ),
                    on_status=lambda m: self._append_system_message("Standalone Chat", m),
                    relay_opt_in=direct_relay_opt,
                )
            else:
                code = legacy_code or ""
                self._append_system_message(
                    "Standalone Chat",
                    "[Joiner] Connecting with 5-word code (LAN / Smart-WAN)...",
                )
                reader, writer, win_label = await smart_connect_sender(
                    code, parallel_streams=1, relay_cfg=relay_cfg
                )
                peer = writer.get_extra_info("peername")
                peer_host = str(peer[0]) if peer else "127.0.0.1"
                peer_port = int(peer[1]) if peer and len(peer) > 1 else 0
                await send_file_session(
                    host=peer_host,
                    port=peer_port,
                    filepath="",
                    pairing_code=code,
                    auto_confirm_sas=False,
                    sas_callback=self._standalone_sas_prompt,
                    cancel_event=stop_ev,
                    stream=(reader, writer),
                    path_label=win_label,
                    on_chat_message=lambda txt: self.receive_peer_message("Standalone Chat", txt),
                    on_chat_status=lambda st: self.update_channel_status("Standalone Chat", st),
                    on_chat_ready=lambda cs: self.bind_live_session(
                        "Standalone Chat", cs.send_chat, win_label, auto_select=True
                    ),
                )
        except asyncio.CancelledError:
            stop_ev.set()
            logger.debug("Standalone chat cancelled cleanly.")
        except Exception as exc:
            hint = (
                "\nTip: For Internet / 4G chat, paste the Host's full Chat Ticket."
                if direct_ticket is None
                else ""
            )
            self._append_system_message(
                "Standalone Chat", f"Chat session ended: {_humanize_error(exc)}{hint}"
            )
        finally:
            self.unbind_live_session("Standalone Chat", "Standalone chat disconnected.")
            self._reset_sa_buttons()


# ---------------------------------------------------------------------------
# Isolated 1-to-1 Transfer Session Card (Progressive Disclosure + Drag & Drop)
# ---------------------------------------------------------------------------

class SessionCard(QFrame):
    """
    Clean AirDrop-style 1-to-1 transfer card.
    - Supports native file/folder Drag & Drop in Send mode.
    - Keeps technical knobs neatly collapsed inside 'Advanced'.
    - Executes all networking natively on the unified qasync asyncio event loop.
    """

    def __init__(self, app: "P2PPrivacyApp", session_num: int, mode: str = "send"):
        super().__init__()
        self.app = app
        self.session_num = session_num
        self.channel_name = f"Session #{session_num}"
        self.mode = mode  # "send" | "receive"

        self.is_running = False
        self._stop_requested = False
        self._async_task: asyncio.Task | None = None
        self.current_sas_pin = "------"
        self._raw_wan_ticket: str | None = None
        self._direct_wan_ticket: WanTicket | None = None

        self.setObjectName("SessionCardSend" if mode == "send" else "SessionCardReceive")
        if mode == "send":
            self.setAcceptDrops(True)

        self.app.chat_hub.ensure_channel(self.channel_name)
        self._build_ui()

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if self.mode == "send" and not self.is_running and event.mimeData().hasUrls():
            event.acceptProposedAction()
        else:
            event.ignore()

    def dropEvent(self, event: QDropEvent) -> None:
        if self.mode == "send" and not self.is_running and event.mimeData().hasUrls():
            urls = event.mimeData().urls()
            if urls:
                local_path = urls[0].toLocalFile()
                if local_path and os.path.exists(local_path):
                    self.path_input.setText(local_path)
                    self.set_status(f"Selected: {os.path.basename(local_path)}")
                    event.acceptProposedAction()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(14, 12, 14, 12)
        root.setSpacing(8)

        # Header Row
        hdr = QHBoxLayout()
        role_txt = "Send File or Folder" if self.mode == "send" else "Receive Files"
        self.title_lbl = QLabel(f"{role_txt}  (#{self.session_num})")
        self.title_lbl.setObjectName("CardTitle")
        hdr.addWidget(self.title_lbl)

        hdr.addStretch()

        self.path_badge = QLabel("Auto LAN/WAN")
        self.path_badge.setObjectName("BadgeNeutral")
        hdr.addWidget(self.path_badge)

        self.sas_badge = QLabel("Code: [ ------ ]")
        self.sas_badge.setObjectName("BadgeNeutral")
        hdr.addWidget(self.sas_badge)

        self.chat_btn = QPushButton("Chat")
        self.chat_btn.clicked.connect(lambda: self.app.focus_card_chat(self.channel_name))
        hdr.addWidget(self.chat_btn)

        self.adv_btn = QPushButton("Advanced")
        self.adv_btn.setCheckable(True)
        self.adv_btn.toggled.connect(self._toggle_advanced)
        hdr.addWidget(self.adv_btn)

        self.remove_btn = QPushButton("X")
        self.remove_btn.setFixedWidth(30)
        self.remove_btn.setToolTip("Remove session card")
        self.remove_btn.clicked.connect(self._on_remove_clicked)
        hdr.addWidget(self.remove_btn)
        root.addLayout(hdr)

        # Row 1: File / Folder Path
        path_row = QHBoxLayout()
        if self.mode == "send":
            lbl = QLabel("Target:")
            lbl.setFixedWidth(74)
            path_row.addWidget(lbl)

            self.path_input = QLineEdit()
            self.path_input.setPlaceholderText("Drag & drop a file/folder here, or click Browse (up to 120 GB)...")
            path_row.addWidget(self.path_input, 1)

            self.btn_file = QPushButton("Select File")
            self.btn_file.clicked.connect(self._pick_file)
            path_row.addWidget(self.btn_file)

            self.btn_folder = QPushButton("Select Folder")
            self.btn_folder.clicked.connect(self._pick_folder)
            path_row.addWidget(self.btn_folder)
        else:
            lbl = QLabel("Save To:")
            lbl.setFixedWidth(74)
            path_row.addWidget(lbl)

            self.path_input = QLineEdit(_default_downloads_dir())
            path_row.addWidget(self.path_input, 1)

            self.btn_folder = QPushButton("Change Folder")
            self.btn_folder.clicked.connect(self._pick_save_dir)
            path_row.addWidget(self.btn_folder)
        root.addLayout(path_row)

        # Row 2: 5-Word Pairing Code
        code_row = QHBoxLayout()
        lbl_code = QLabel("Your Code:" if self.mode == "receive" else "Friend Code:")
        lbl_code.setFixedWidth(74)
        code_row.addWidget(lbl_code)

        init_code = generate_pairing_code() if self.mode == "receive" else ""
        self.code_input = QLineEdit(init_code)
        self.code_input.setObjectName("CodeField")
        self.code_input.setPlaceholderText(
            "Enter your 5-word code, or paste your friend's private internet ticket..."
        )
        self.code_input.textChanged.connect(self._on_code_text_changed)
        code_row.addWidget(self.code_input, 1)

        if self.mode == "receive":
            self.copy_btn = QPushButton("Copy Code")
            self.copy_btn.setObjectName("AccentBtn")
            self.copy_btn.clicked.connect(self._copy_code)
            code_row.addWidget(self.copy_btn)

            self.new_code_btn = QPushButton("New Code")
            self.new_code_btn.clicked.connect(self._generate_new_code)
            code_row.addWidget(self.new_code_btn)
            self.wan_direct_btn = QPushButton("Receive over Internet")
            self.wan_direct_btn.setObjectName("AccentBtn")
            self.wan_direct_btn.clicked.connect(self._start_direct_wan_receive)
            code_row.addWidget(self.wan_direct_btn)
        else:
            self.paste_btn = QPushButton("Paste Ticket")
            self.paste_btn.setObjectName("AccentBtn")
            self.paste_btn.setToolTip("Paste a private internet ticket, legacy WAN ticket, or 5-word code.")
            self.paste_btn.clicked.connect(self._paste_code)
            code_row.addWidget(self.paste_btn)
        root.addLayout(code_row)

        # Collapsible Advanced Drawer (Hidden by Default)
        self.advanced_drawer = QFrame()
        self.advanced_drawer.setObjectName("AdvancedDrawer")
        adv_lay = QVBoxLayout(self.advanced_drawer)
        adv_lay.setContentsMargins(10, 8, 10, 8)
        adv_lay.setSpacing(6)

        chk_row = QHBoxLayout()
        self.smart_chk = QCheckBox("Smart 5-Word (Auto WAN/LAN)")
        self.smart_chk.setChecked(True)
        self.smart_chk.toggled.connect(self._on_smart_mode_toggled)
        chk_row.addWidget(self.smart_chk)

        self.multistream_chk = QCheckBox("4x Multi-Stream")
        self.multistream_chk.setChecked(True)
        chk_row.addWidget(self.multistream_chk)

        if self.mode == "send":
            self.ignore_junk_chk = QCheckBox("Ignore Junk (.git/venv)")
            self.ignore_junk_chk.setChecked(True)
            chk_row.addWidget(self.ignore_junk_chk)

            self.delta_chk = QCheckBox("Delta Sync")
            self.delta_chk.setChecked(False)
            chk_row.addWidget(self.delta_chk)
        else:
            self.delta_chk = QCheckBox("Allow Delta Sync")
            self.delta_chk.setChecked(True)
            chk_row.addWidget(self.delta_chk)

        self.auto_sas_chk = QCheckBox("Skip Code Check (Lab Only)")
        self.auto_sas_chk.setChecked(False)
        chk_row.addWidget(self.auto_sas_chk)
        chk_row.addStretch()
        adv_lay.addLayout(chk_row)

        # Manual IP / Port / Legacy WAN Ticket row (shown when Smart Mode is unchecked)
        self.manual_net_widget = QWidget()
        man_row = QHBoxLayout(self.manual_net_widget)
        man_row.setContentsMargins(0, 2, 0, 0)

        if self.mode == "send":
            man_row.addWidget(QLabel("Host IP:"))
            self.ip_input = QLineEdit("127.0.0.1")
            self.ip_input.setFixedWidth(140)
            man_row.addWidget(self.ip_input)
            man_row.addWidget(QLabel("Port:"))
        else:
            man_row.addWidget(QLabel("Bind Port:"))

        self.port_input = QLineEdit(str(_find_free_port(DEFAULT_PORT)))
        self.port_input.setFixedWidth(78)
        man_row.addWidget(self.port_input)

        self.wan_legacy_chk = QCheckBox("Legacy WAN1 / Relay Ticket")
        self.wan_legacy_chk.setChecked(False)
        man_row.addWidget(self.wan_legacy_chk)
        man_row.addStretch()

        self.manual_net_widget.hide()
        adv_lay.addWidget(self.manual_net_widget)

        self.advanced_drawer.hide()
        root.addWidget(self.advanced_drawer)

        # Row 3: Progress Bar + Primary Action Button
        prog_row = QHBoxLayout()
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 1000)
        self.progress_bar.setValue(0)
        self.progress_bar.setFormat("%p%")
        prog_row.addWidget(self.progress_bar, 1)

        btn_txt = "Send Now" if self.mode == "send" else "Start Receiving"
        self.action_btn = QPushButton(btn_txt)
        self.action_btn.setObjectName("PrimarySendBtn" if self.mode == "send" else "PrimaryRecvBtn")
        self.action_btn.setFixedWidth(145)
        self.action_btn.clicked.connect(self._on_action_clicked)
        prog_row.addWidget(self.action_btn)
        root.addLayout(prog_row)

        # Row 4: Friendly Status Line
        hint = (
            "Select or drop a file/folder, then paste a private ticket for internet transfers or enter a 5-word code."
            if self.mode == "send"
            else "For internet transfers, click 'Receive over Internet' to copy a private ticket. For nearby devices, share your 5-word code."
        )
        self.status_lbl = QLabel(hint)
        self.status_lbl.setObjectName("MutedLabel")
        self.status_lbl.setWordWrap(True)
        root.addWidget(self.status_lbl)

    def _toggle_advanced(self, checked: bool) -> None:
        self.advanced_drawer.setVisible(checked)
        self.adv_btn.setText("Hide Advanced" if checked else "Advanced")

    def _on_smart_mode_toggled(self, checked: bool) -> None:
        self.manual_net_widget.setVisible(not checked)
        self.multistream_chk.setEnabled(checked)
        if checked:
            self.set_path_badge("Auto LAN/WAN", "BadgeNeutral")
        else:
            self.set_path_badge("Manual / Ticket Mode", "BadgeWarning")

    def _pick_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select File to Send")
        if path:
            self.path_input.setText(path)

    def _pick_folder(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Select Folder to Send")
        if path:
            self.path_input.setText(path)

    def _pick_save_dir(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Select Download Folder")
        if path:
            self.path_input.setText(path)

    def _generate_new_code(self) -> None:
        if self.is_running:
            return
        self._raw_wan_ticket = None
        self._direct_wan_ticket = None
        self.code_input.setText(generate_pairing_code())
        self.set_status("Generated a fresh 5-word code. Click 'Copy Code' to share it.")

    def _on_code_text_changed(self, text: str) -> None:
        ticket = self._direct_wan_ticket
        if ticket is not None and text.strip() != ticket.encode():
            self._direct_wan_ticket = None
            self._raw_wan_ticket = None

    def _start_direct_wan_receive(self) -> None:
        if self.is_running:
            return
        try:
            code = normalize_pairing_code(self.code_input.text())
            ticket = WanTicket.generate(code)
        except ValueError as exc:
            self.set_status(f"Please enter a valid 5-word code: {exc}")
            return

        self._direct_wan_ticket = ticket
        self._raw_wan_ticket = ticket.encode()
        QApplication.clipboard().setText(ticket.encode())
        self.set_path_badge("Connecting securely", "BadgeNeutral")
        self.set_status("Private internet ticket copied. Waiting for your friend...")
        self.start_session()

    def _copy_code(self) -> None:
        val = self._raw_wan_ticket or self.code_input.text().strip()
        if not val:
            self.set_status("Nothing to copy yet.")
            return
        QApplication.clipboard().setText(val)
        if self._direct_wan_ticket is not None:
            self.set_status("Private internet ticket copied. Share it with your friend.")
        else:
            self.set_status("Code copied to clipboard! Share it with your friend and click 'Start Receiving'.")

    def _paste_code(self) -> None:
        if self.is_running:
            return
        clip = QApplication.clipboard().text().strip()
        if not clip:
            self.set_status("Clipboard is empty.")
            return

        try:
            direct_ticket = WanTicket.parse(clip)
        except ValueError:
            direct_ticket = None
        if direct_ticket is not None:
            self._direct_wan_ticket = None
            self._raw_wan_ticket = clip
            self.code_input.setText(clip)
            self.smart_chk.setChecked(True)
            self._direct_wan_ticket = direct_ticket
            self.wan_legacy_chk.setChecked(False)
            self.set_path_badge("Internet Ticket", "BadgeNeutral")
            self.set_status("Private internet ticket pasted. Click 'Send Now' to connect.")
            return

        self._direct_wan_ticket = None
        if clip.startswith("WAN1-") or "@" in clip or ":" in clip:
            self._raw_wan_ticket = clip
            self.smart_chk.setChecked(False)
            self.wan_legacy_chk.setChecked(True)
            self.code_input.setText(clip)
            self.set_status("Pasted WAN ticket - ready to send!")
        else:
            self._raw_wan_ticket = None
            self.smart_chk.setChecked(True)
            self.wan_legacy_chk.setChecked(False)
            self.code_input.setText(normalize_pairing_code(clip))
            self.set_status("Pasted 5-word code - click 'Send Now' to start.")

    def set_status(self, text: str) -> None:
        self.status_lbl.setText(text)

    def set_path_badge(self, text: str, badge_style: str = "BadgeSuccess") -> None:
        self.path_badge.setText(text)
        self.path_badge.setObjectName(badge_style)
        _repolish(self.path_badge)

    def _get_direct_relay_opt_in(self, relay_cfg) -> RelayOptInConfig | None:
        if relay_cfg is None or not self.app._direct_relay_enabled:
            return None
        return RelayOptInConfig(
            host=relay_cfg.host,
            port=relay_cfg.port,
            token=relay_cfg.token,
            fingerprint=relay_cfg.fingerprint,
            use_tls=relay_cfg.tls,
            insecure=not relay_cfg.tls,
        )

    def _on_direct_wan_status(self, message: str) -> None:
        connected = re.match(r"^Connected via (.+) \(([\d.]+) ms\)$", message)
        if connected is not None:
            path_label, rtt_ms = connected.groups()
            badge = format_friendly_path_badge(path_label, float(rtt_ms))
            badge_style = "BadgeWarning" if "Relay" in path_label else "BadgeSuccess"
            self.set_path_badge(badge, badge_style)
            self.set_status(f"Connected: {badge}")
        elif "falling back to opt-in blind relay" in message.lower():
            self.set_status("Direct internet route unavailable. Trying your configured relay...")
        elif "retry" in message.lower() or "interrupted" in message.lower():
            self.set_status("Connection interrupted. Reconnecting automatically...")
        else:
            self.set_status("Finding a secure direct connection...")

    def _apply_direct_wan_summary(self, summary) -> None:
        for attempt in reversed(summary.attempts):
            if attempt.succeeded:
                badge = format_friendly_path_badge(attempt.path_label, attempt.rtt_ms)
                badge_style = "BadgeWarning" if "Relay" in attempt.path_label else "BadgeSuccess"
                self.set_path_badge(badge, badge_style)
                return

    def set_sas_pin(self, pin: str) -> None:
        self.current_sas_pin = pin
        self.sas_badge.setText(f"Code: [ {pin} ]")
        self.sas_badge.setObjectName("BadgeWarning")
        _repolish(self.sas_badge)

    def update_progress_ui(
        self, frac: float, done_b: int, total_b: int, speed_mbps: float, eta_s: float
    ) -> None:
        done_mb = done_b / (1024 * 1024)
        tot_mb = total_b / (1024 * 1024)
        pct = frac * 100.0
        self.progress_bar.setValue(int(frac * 1000))
        self.status_lbl.setText(
            f"{pct:5.1f}%  |  {done_mb:,.1f} / {tot_mb:,.1f} MB  |  "
            f"{speed_mbps:,.1f} MB/s  |  ETA: {eta_s:,.0f}s"
        )

    def _set_controls_locked(self, locked: bool) -> None:
        enabled = not locked
        self.code_input.setEnabled(enabled)
        self.path_input.setEnabled(enabled)
        self.smart_chk.setEnabled(enabled)
        self.multistream_chk.setEnabled(enabled and self.smart_chk.isChecked())
        if self.mode == "receive":
            self.new_code_btn.setEnabled(enabled)
            self.btn_folder.setEnabled(enabled)
            self.wan_direct_btn.setEnabled(enabled)
        else:
            self.btn_file.setEnabled(enabled)
            self.btn_folder.setEnabled(enabled)

        if locked:
            self.setObjectName("SessionCardActive")
            self.action_btn.setText("Cancel")
            self.action_btn.setObjectName("DangerBtn")
        else:
            self.setObjectName("SessionCardSend" if self.mode == "send" else "SessionCardReceive")
            self.action_btn.setText("Send Now" if self.mode == "send" else "Start Receiving")
            self.action_btn.setObjectName("PrimarySendBtn" if self.mode == "send" else "PrimaryRecvBtn")

        _repolish(self)
        _repolish(self.action_btn)

    async def _gui_sas_prompt(self, sas_pin_or_prompt: str, peer_id: str | None = None) -> bool:
        """Non-blocking Qt SAS verification dialog backed by asyncio.Future."""
        if len(sas_pin_or_prompt) == 6 and sas_pin_or_prompt.isdigit():
            self.set_sas_pin(sas_pin_or_prompt)
            peer_txt = f"Device ID: {peer_id}" if peer_id else "New device connection"
        else:
            m = _PROMPT_SAS_REGEX.search(sas_pin_or_prompt)
            if m:
                self.set_sas_pin(m.group(1))
            peer_txt = sas_pin_or_prompt

        fut: asyncio.Future[bool] = asyncio.get_running_loop().create_future()

        msg = QMessageBox(self)
        msg.setWindowTitle("Confirm Security Code (First-Time Pairing)")
        msg.setIcon(QMessageBox.Icon.Question)
        msg.setText(
            f"Verify Your Friend's Device\n\n"
            f"Security Code:   [  {self.current_sas_pin}  ]\n"
            f"{peer_txt}\n\n"
            f"Does your friend's screen show [ {self.current_sas_pin} ]?\n"
            f"(Once confirmed, this device will be remembered automatically.)"
        )
        msg.setStandardButtons(
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        msg.setDefaultButton(QMessageBox.StandardButton.Yes)
        msg.setWindowModality(Qt.WindowModality.WindowModal)

        def _on_finished(result: int) -> None:
            if not fut.done():
                fut.set_result(result == int(QMessageBox.StandardButton.Yes))

        msg.finished.connect(_on_finished)
        msg.open()

        try:
            return await fut
        except asyncio.CancelledError:
            msg.close()
            raise

    def _build_protocol_kwargs(self, func: Callable, extra: dict[str, Any]) -> dict[str, Any]:
        sig = inspect.signature(func)
        supported = set(sig.parameters.keys())
        prog = _QtProgressAdapter(self)

        candidates = {
            "auto_confirm_sas": self.auto_sas_chk.isChecked(),
            "sas_callback": self._gui_sas_prompt,
            "on_sas": self.set_sas_pin,
            "progress_callback": prog,
            "progress_factory": lambda total=0, **kw: _QtProgressAdapter(self, total=total),
            "ignore_junk": self.ignore_junk_chk.isChecked() if self.mode == "send" else True,
            "delta": self.delta_chk.isChecked(),
            "on_chat_message": lambda txt: self.app.chat_hub.receive_peer_message(
                self.channel_name, txt
            ),
            "on_chat_status": lambda st: self.app.chat_hub.update_channel_status(
                self.channel_name, st
            ),
            "on_chat_ready": lambda chat_sess: self.app.chat_hub.bind_live_session(
                self.channel_name,
                chat_sess.send_chat,
                getattr(chat_sess, "path", "Encrypted Link"),
                auto_select=False,
            ),
        }
        candidates.update(extra)
        return {k: v for k, v in candidates.items() if k in supported}

    def _on_action_clicked(self) -> None:
        if self.is_running:
            self.stop_session()
        else:
            self.start_session()

    def start_session(self) -> None:
        if self.is_running:
            return

        target_path = self.path_input.text().strip()
        if self.mode == "send" and (not target_path or not os.path.exists(target_path)):
            self.set_status("Please choose a valid file or folder to send first.")
            return

        raw_code = (self._raw_wan_ticket or self.code_input.text()).strip()
        if not raw_code:
            self.set_status("Please paste or generate a 5-word pairing code first.")
            return

        self.is_running = True
        self._stop_requested = False
        self.progress_bar.setValue(0)
        self._set_controls_locked(True)
        self.app.update_active_tunnel_count()

        if self.mode == "send":
            self._async_task = self.app.spawn_task(self._sender_coro(target_path, raw_code))
        else:
            os.makedirs(target_path, exist_ok=True)
            self._async_task = self.app.spawn_task(self._receiver_coro(target_path, raw_code))

    def stop_session(self) -> None:
        self._stop_requested = True
        if self._async_task is not None and not self._async_task.done():
            self._async_task.cancel()
        self.set_status("Stopping session...")

    def _on_remove_clicked(self) -> None:
        if self.is_running:
            self.stop_session()
        self.app.chat_hub.remove_channel(self.channel_name)
        self.app.remove_card(self)

    async def _sender_coro(self, filepath: str, raw_code: str) -> None:
        use_smart = self.smart_chk.isChecked()
        use_legacy_wan = self.wan_legacy_chk.isChecked()
        n_streams = 4 if self.multistream_chk.isChecked() else 1
        relay_cfg = self.app.get_active_relay_config()
        direct_ticket = self._direct_wan_ticket if self.mode == "send" else None

        if direct_ticket is None and not use_legacy_wan:
            try:
                direct_ticket = WanTicket.parse(raw_code)
            except ValueError:
                direct_ticket = None

        try:
            if direct_ticket is not None:
                self.set_status("Connecting securely over the internet...")
                kw = self._build_protocol_kwargs(
                    direct_send_file,
                    {
                        "max_reconnects": 4,
                        "relay_opt_in": self._get_direct_relay_opt_in(relay_cfg),
                        "on_status": self._on_direct_wan_status,
                    },
                )
                summary = await direct_send_file(filepath, direct_ticket, **kw)
                self._apply_direct_wan_summary(summary)
                if summary.completed:
                    self.progress_bar.setValue(1000)
                    self.set_status("Transfer complete & verified.")
                else:
                    self.set_status("Transfer could not be completed.")
                return
            elif use_smart:
                code = normalize_pairing_code(raw_code)
                max_reconnects = 5
                for attempt in range(max_reconnects + 1):
                    try:
                        self.set_status(f"Connecting to peer (Attempt #{attempt + 1})...")
                        reader, writer, win_label = await smart_connect_sender(
                            code,
                            status_cb=lambda m: self.set_status(m),
                            attempt=attempt,
                            parallel_streams=n_streams,
                            relay_cfg=relay_cfg,
                        )
                        self.set_path_badge(win_label, "BadgeSuccess")
                        peer = writer.get_extra_info("peername")
                        peer_host = str(peer[0]) if peer else "127.0.0.1"
                        peer_port = int(peer[1]) if peer and len(peer) > 1 else 0

                        kw = self._build_protocol_kwargs(
                            send_file_session,
                            {"stream": (reader, writer), "path_label": win_label},
                        )
                        await send_file_session(
                            host=peer_host,
                            port=peer_port,
                            filepath=filepath,
                            pairing_code=code,
                            **kw,
                        )
                        self.progress_bar.setValue(1000)
                        self.set_status(f"Transfer complete & verified via {win_label}!")
                        return
                    except (
                        ConnectionError,
                        asyncio.IncompleteReadError,
                        asyncio.TimeoutError,
                        TimeoutError,
                        OSError,
                    ) as exc:
                        if self._stop_requested or attempt >= max_reconnects:
                            raise
                        self.set_status(
                            f"Connection interrupted ({type(exc).__name__}). Reconnecting (#{attempt + 1})..."
                        )
                        await asyncio.sleep(0.4)
            elif use_legacy_wan and split_wan_ticket is not None and wan_send_session is not None:
                cands = extract_wan_candidates(raw_code) if extract_wan_candidates else None
                room, d_host, d_port, code_part = split_wan_ticket(raw_code)
                code = normalize_pairing_code(code_part)
                host = d_host or self.ip_input.text().strip() or None
                port = d_port or int(self.port_input.text().strip() or DEFAULT_PORT)

                async def _send_over_cand(t_host: str, t_port: int, stream, path_label: str = "WAN"):
                    self.set_path_badge(path_label, "BadgeSuccess")
                    kw = self._build_protocol_kwargs(
                        send_file_session,
                        {"stream": stream, "path_label": path_label},
                    )
                    await send_file_session(
                        host=t_host,
                        port=t_port,
                        filepath=filepath,
                        pairing_code=code,
                        **kw,
                    )

                win_path = await wan_send_session(
                    relay_cfg=relay_cfg,
                    room=room,
                    direct_host=host,
                    direct_port=port,
                    send_session_fn=_send_over_cand,
                    retries=3,
                    candidates=cands,
                    log=lambda m: self.set_status(m),
                )
                self.progress_bar.setValue(1000)
                self.set_status(f"Transfer complete via {win_path}!")
            else:
                host = self.ip_input.text().strip() or "127.0.0.1"
                port = int(self.port_input.text().strip() or DEFAULT_PORT)
                code = normalize_pairing_code(raw_code)
                kw = self._build_protocol_kwargs(send_file_session, {"path_label": "Manual LAN"})
                await send_file_session(
                    host=host, port=port, filepath=filepath, pairing_code=code, **kw
                )
                self.progress_bar.setValue(1000)
                self.set_status("Manual LAN transfer complete & verified!")
        except asyncio.CancelledError:
            self.set_status("Transfer cancelled.")
        except Exception as exc:
            self.set_status(f"Transfer failed: {_humanize_error(exc)}")
        finally:
            if direct_ticket is not None:
                self._direct_wan_ticket = None
                self._raw_wan_ticket = None
                self.code_input.clear()
            self.is_running = False
            self._set_controls_locked(False)
            self.app.chat_hub.unbind_live_session(self.channel_name)
            self.app.update_active_tunnel_count()

    async def _receiver_coro(self, save_dir: str, raw_code: str) -> None:
        use_smart = self.smart_chk.isChecked()
        n_streams = 4 if self.multistream_chk.isChecked() else 1
        relay_cfg = self.app.get_active_relay_config()
        direct_ticket = self._direct_wan_ticket if self.mode == "receive" else None

        try:
            if direct_ticket is not None:
                self.set_status("Connecting securely over the internet...")
                kw = self._build_protocol_kwargs(
                    direct_receive_file,
                    {
                        "max_reconnects": 4,
                        "relay_opt_in": self._get_direct_relay_opt_in(relay_cfg),
                        "on_status": self._on_direct_wan_status,
                    },
                )
                summary = await direct_receive_file(direct_ticket, save_dir, **kw)
                self._apply_direct_wan_summary(summary)
                if summary.completed:
                    self.progress_bar.setValue(1000)
                    self.set_status(f"Received & verified in '{save_dir}'.")
                else:
                    self.set_status("The transfer could not be completed.")
                return

            code = normalize_pairing_code(raw_code)
            if use_smart:
                done_ev = asyncio.Event()
                max_reconnects = 5
                for attempt in range(max_reconnects + 1):
                    try:
                        self.set_status(f"Waiting for sender (Code: {code})...")
                        reader, writer, win_label = await smart_accept_receiver(
                            code,
                            status_cb=lambda m: self.set_status(m),
                            attempt=attempt,
                            parallel_streams=n_streams,
                            relay_cfg=relay_cfg,
                        )
                        self.set_path_badge(win_label, "BadgeSuccess")
                        kw = self._build_protocol_kwargs(
                            handle_receiver_session,
                            {
                                "done_event": done_ev,
                                "path_label": win_label,
                                "raise_on_error": True,
                            },
                        )
                        await handle_receiver_session(reader, writer, code, save_dir, **kw)
                        if done_ev.is_set():
                            self.progress_bar.setValue(1000)
                            self.set_status(f"Received & verified in '{save_dir}' via {win_label}!")
                            return
                    except (PermissionError, ValueError, MemoryError):
                        raise
                    except (
                        ConnectionError,
                        asyncio.IncompleteReadError,
                        asyncio.TimeoutError,
                        TimeoutError,
                        OSError,
                    ) as exc:
                        if self._stop_requested or attempt >= max_reconnects:
                            raise
                        self.set_status(
                            f"Connection dropped ({_humanize_error(exc)}); waiting to resume (#{attempt + 1})..."
                        )
                        await asyncio.sleep(0.3)

                    if self._stop_requested or attempt >= max_reconnects:
                        raise ConnectionError("Transfer incomplete after auto-reconnect attempts.")
            else:
                port = _find_free_port(int(self.port_input.text().strip() or DEFAULT_PORT))
                self.port_input.setText(str(port))
                done_ev = asyncio.Event()
                limiter = RateLimiter()
                active_client_tasks: set[asyncio.Task] = set()
                beacon = LANDiscoveryBeacon(port=port)

                async def _client_handler(r: asyncio.StreamReader, w: asyncio.StreamWriter):
                    t = asyncio.current_task()
                    if t is not None:
                        active_client_tasks.add(t)
                    try:
                        kw = self._build_protocol_kwargs(
                            handle_receiver_session,
                            {
                                "done_event": done_ev,
                                "rate_limiter": limiter,
                                "path_label": "LAN",
                                "on_error": lambda e: self.set_status(
                                    f"Rejected connection: {_humanize_error(e)}"
                                ),
                            },
                        )
                        await handle_receiver_session(r, w, code, save_dir, **kw)
                    finally:
                        if t is not None:
                            active_client_tasks.discard(t)

                srv = None
                try:
                    await asyncio.to_thread(beacon.start)
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    sock.bind(("", port))
                    srv = await asyncio.start_server(_client_handler, sock=sock)
                    self.set_status(
                        f"Listening on LAN {get_local_lan_ip()}:{port}  |  Code: {code}"
                    )
                    while not done_ev.is_set() and not self._stop_requested:
                        await asyncio.sleep(0.15)
                    if done_ev.is_set():
                        self.progress_bar.setValue(1000)
                        self.set_status(f"File received & verified in '{save_dir}'!")
                finally:
                    await asyncio.to_thread(beacon.stop)
                    if srv is not None:
                        srv.close()
                    for ct in list(active_client_tasks):
                        ct.cancel()
                    if active_client_tasks:
                        await asyncio.gather(*active_client_tasks, return_exceptions=True)
        except asyncio.CancelledError:
            self.set_status("Receiver stopped.")
        except Exception as exc:
            self.set_status(f"Receiver error: {_humanize_error(exc)}")
        finally:
            if direct_ticket is not None:
                self._direct_wan_ticket = None
                self._raw_wan_ticket = None
            self.is_running = False
            self._set_controls_locked(False)
            self.app.chat_hub.unbind_live_session(self.channel_name)
            self.app.update_active_tunnel_count()


# ---------------------------------------------------------------------------
# Main Application Window (PySide6 + qasync, Dark/Light Theme Switcher)
# ---------------------------------------------------------------------------

class P2PPrivacyApp(QMainWindow):
    """
    Main PySide6 Application Window (100% English, Dark & Light Mode).
    """

    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"P2P Zero-Trust File Transfer v{__version__}")
        self.resize(1180, 760)
        self.setMinimumSize(900, 580)

        self._background_tasks: set[asyncio.Task] = set()
        self.cards: list[SessionCard] = []
        self._session_counter = 0
        self._phone_portal = None
        self._phone_bridge_enabled = False
        self._phone_portal_log: list[str] = []
        self._phone_feed_cb: Callable[[str], None] | None = None
        self.closed_event: asyncio.Event | None = None

        self._theme_mode = "dark"  # "dark" | "light"
        self._relay_addr = ""
        self._relay_access = ""
        self._relay_fp = ""
        self._relay_insecure = False
        self._direct_relay_enabled = False
        self._load_settings()

        self._build_ui()
        self.apply_theme(self._theme_mode, save=False)

        self.add_card("send")
        self.add_card("receive")

    def spawn_task(self, coro: Coroutine[Any, Any, Any]) -> asyncio.Task:
        """Create a tracked asyncio task on the unified qasync loop."""
        task = asyncio.create_task(coro)
        self._background_tasks.add(task)

        def _on_done(t: asyncio.Task) -> None:
            self._background_tasks.discard(t)
            if not t.cancelled():
                exc = t.exception()
                if exc is not None:
                    logger.debug("Background task ended with exception: %s", exc)

        task.add_done_callback(_on_done)
        return task

    def get_active_relay_config(self):
        if not self._relay_addr or make_relay_config is None:
            return None
        try:
            return make_relay_config(
                self._relay_addr,
                self._relay_access or None,
                self._relay_fp or None,
                self._relay_insecure,
            )
        except Exception as exc:
            logger.debug("Invalid relay configuration skipped: %s", exc)
            return None

    def get_direct_relay_opt_in(self, relay_cfg=None) -> RelayOptInConfig | None:
        cfg = relay_cfg if relay_cfg is not None else self.get_active_relay_config()
        if cfg is None or not self._direct_relay_enabled:
            return None
        return RelayOptInConfig(
            host=cfg.host,
            port=cfg.port,
            token=cfg.token,
            fingerprint=cfg.fingerprint,
            use_tls=cfg.tls,
            insecure=not cfg.tls,
        )

    def refresh_local_ip_header(self) -> str:
        ip = get_local_lan_ip()
        self.header_sub_lbl.setText(
            f"Local IP: {ip}  |  End-to-End Encrypted (SPAKE2 + AES-256-GCM + BLAKE2b)  |  Up to 120 GB"
        )
        return ip

    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        main_lay = QVBoxLayout(central)
        main_lay.setContentsMargins(0, 0, 0, 0)
        main_lay.setSpacing(0)

        # 1. Clean Top Header Bar
        header = QFrame()
        header.setObjectName("HeaderBar")
        hdr_lay = QHBoxLayout(header)
        hdr_lay.setContentsMargins(18, 12, 18, 12)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        t_lbl = QLabel(f"P2P Zero-Trust File Transfer  v{__version__}")
        t_lbl.setObjectName("HeaderTitle")
        title_col.addWidget(t_lbl)

        self.header_sub_lbl = QLabel()
        self.header_sub_lbl.setObjectName("HeaderSub")
        title_col.addWidget(self.header_sub_lbl)
        self.refresh_local_ip_header()
        hdr_lay.addLayout(title_col)

        hdr_lay.addStretch()

        self.active_badge = QLabel("READY (5-WORD DIRECT CONNECT)")
        self.active_badge.setObjectName("BadgeNeutral")
        hdr_lay.addWidget(self.active_badge)
        main_lay.addWidget(header)

        # 2. Action Toolbar
        toolbar = QFrame()
        toolbar.setObjectName("ToolBarFrame")
        tb_lay = QHBoxLayout(toolbar)
        tb_lay.setContentsMargins(14, 8, 14, 8)
        tb_lay.setSpacing(8)

        btn_send = QPushButton("+ Send File/Folder")
        btn_send.setObjectName("PrimarySendBtn")
        btn_send.clicked.connect(lambda: self.add_card("send"))
        tb_lay.addWidget(btn_send)

        btn_recv = QPushButton("+ Receive Files")
        btn_recv.setObjectName("PrimaryRecvBtn")
        btn_recv.clicked.connect(lambda: self.add_card("receive"))
        tb_lay.addWidget(btn_recv)

        btn_phone = QPushButton("Phone Portal")
        btn_phone.setObjectName("PurpleBtn")
        btn_phone.clicked.connect(lambda: self.spawn_task(self._open_phone_portal_dialog()))
        tb_lay.addWidget(btn_phone)

        btn_scan = QPushButton("Nearby Devices")
        btn_scan.clicked.connect(lambda: self.spawn_task(self._scan_lan_receivers()))
        tb_lay.addWidget(btn_scan)

        btn_tofu = QPushButton("Trusted Devices")
        btn_tofu.clicked.connect(self._open_tofu_dialog)
        tb_lay.addWidget(btn_tofu)

        btn_wan = QPushButton("Network & Relay")
        btn_wan.clicked.connect(self._open_wan_dialog)
        tb_lay.addWidget(btn_wan)

        tb_lay.addStretch()

        self.theme_toggle_btn = QPushButton("Light Mode")
        self.theme_toggle_btn.clicked.connect(self.toggle_theme)
        tb_lay.addWidget(self.theme_toggle_btn)

        self.toggle_chat_btn = QPushButton("Show Chat Hub")
        self.toggle_chat_btn.clicked.connect(self.toggle_chat_hub)
        tb_lay.addWidget(self.toggle_chat_btn)
        main_lay.addWidget(toolbar)

        # 3. Main Split Workspace
        workspace_wrap = QWidget()
        ws_lay = QHBoxLayout(workspace_wrap)
        ws_lay.setContentsMargins(12, 12, 12, 12)
        ws_lay.setSpacing(10)

        self.splitter = QSplitter(Qt.Orientation.Horizontal)

        # Left: Scrollable Transfer Cards Deck
        self.cards_scroll = QScrollArea()
        self.cards_scroll.setWidgetResizable(True)
        self.cards_container = QWidget()
        self.cards_container.setObjectName("ScrollContainer")
        self.cards_layout = QVBoxLayout(self.cards_container)
        self.cards_layout.setContentsMargins(2, 2, 6, 2)
        self.cards_layout.setSpacing(10)

        # Empty State Widget
        self.empty_frame = QFrame()
        self.empty_frame.setObjectName("SubPanel")
        emp_lay = QVBoxLayout(self.empty_frame)
        emp_lay.setContentsMargins(24, 32, 24, 32)
        emp_lbl = QLabel(
            "No active transfer cards.\nClick '+ Send File/Folder' or '+ Receive Files' to begin."
        )
        emp_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        emp_lbl.setObjectName("MutedLabel")
        emp_lay.addWidget(emp_lbl)
        self.empty_frame.hide()
        self.cards_layout.addWidget(self.empty_frame)
        self.cards_layout.addStretch(1)

        self.cards_scroll.setWidget(self.cards_container)
        self.splitter.addWidget(self.cards_scroll)

        # Right: Encrypted Chat Hub (Hidden by default)
        self.chat_hub = EncryptedChatHub(self)
        self.chat_hub.hide()
        self.splitter.addWidget(self.chat_hub)

        self.splitter.setStretchFactor(0, 3)
        self.splitter.setStretchFactor(1, 1)

        ws_lay.addWidget(self.splitter)
        main_lay.addWidget(workspace_wrap, 1)

    # ---- Theme Management (Dark / Light Mode) ----

    def apply_theme(self, mode: str, save: bool = True) -> None:
        self._theme_mode = "light" if mode == "light" else "dark"
        app_inst = QApplication.instance()
        if app_inst is not None:
            app_inst.setStyleSheet(LIGHT_QSS if self._theme_mode == "light" else DARK_QSS)
        self.theme_toggle_btn.setText(
            "Dark Mode" if self._theme_mode == "light" else "Light Mode"
        )
        if save:
            self._save_settings()

    def toggle_theme(self) -> None:
        next_mode = "light" if self._theme_mode == "dark" else "dark"
        self.apply_theme(next_mode, save=True)

    # ---- Chat Hub & Session Cards ----

    def update_chat_toggle_badge(self) -> None:
        unread = self.chat_hub.total_unread_count()
        if self.chat_hub.isVisible():
            self.toggle_chat_btn.setText("Hide Chat Hub")
            self.toggle_chat_btn.setObjectName("AccentBtn")
        elif unread > 0:
            self.toggle_chat_btn.setText(f"Chat Hub ({unread})")
            self.toggle_chat_btn.setObjectName("WarningBtn")
        else:
            self.toggle_chat_btn.setText("Show Chat Hub")
            self.toggle_chat_btn.setObjectName("")
        _repolish(self.toggle_chat_btn)

    def toggle_chat_hub(self) -> None:
        show = not self.chat_hub.isVisible()
        self.chat_hub.setVisible(show)
        if show:
            self.chat_hub._unread[self.chat_hub._active_channel] = 0
            self.chat_hub._update_unread_badge()
        self.update_chat_toggle_badge()

    def focus_card_chat(self, channel_name: str) -> None:
        if not self.chat_hub.isVisible():
            self.toggle_chat_hub()
        self.chat_hub.select_channel(channel_name)

    def add_card(self, mode: str = "send") -> SessionCard:
        self.empty_frame.hide()
        self._session_counter += 1
        card = SessionCard(self, session_num=self._session_counter, mode=mode)
        # Insert before the trailing stretch item
        insert_idx = max(0, self.cards_layout.count() - 1)
        self.cards_layout.insertWidget(insert_idx, card)
        self.cards.append(card)
        return card

    def remove_card(self, card: SessionCard) -> None:
        if card in self.cards:
            self.cards.remove(card)
        self.cards_layout.removeWidget(card)
        card.deleteLater()
        self.update_active_tunnel_count()
        if not self.cards:
            self.empty_frame.show()

    def update_active_tunnel_count(self) -> None:
        active = sum(1 for c in self.cards if c.is_running)
        if active > 0:
            self.active_badge.setText(f"ACTIVE TRANSFERS: {active}")
            self.active_badge.setObjectName("BadgeSuccess")
        else:
            self.active_badge.setText("READY (5-WORD DIRECT CONNECT)")
            self.active_badge.setObjectName("BadgeNeutral")
        _repolish(self.active_badge)

    # ---- Nearby LAN Discovery Dialog ----

    async def _scan_lan_receivers(self) -> None:
        peers = await asyncio.to_thread(discover_lan_peers, 1.8)
        dlg = QDialog(self)
        dlg.setWindowTitle("Nearby LAN Devices")
        dlg.resize(500, 320)
        lay = QVBoxLayout(dlg)

        hdr = QLabel("Active Receivers Found on Local Wi-Fi / LAN")
        hdr.setObjectName("CardTitle")
        lay.addWidget(hdr)

        if not peers:
            empty = QLabel(
                "No manual LAN listeners detected.\n\n"
                "Tip: In the default 5-Word Mode, you do not need to scan — just paste your friend's 5-word code."
            )
            empty.setObjectName("MutedLabel")
            empty.setWordWrap(True)
            empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
            lay.addWidget(empty, 1)
        else:
            scroll = QScrollArea()
            scroll.setWidgetResizable(True)
            box = QWidget()
            box_lay = QVBoxLayout(box)

            items = (
                [{"name": k, "ip": v[0], "port": v[1]} for k, v in peers.items()]
                if isinstance(peers, dict)
                else peers
            )
            for p in items:
                row = QFrame()
                row.setObjectName("SubPanel")
                rl = QHBoxLayout(row)
                host = str(p.get("ip") or p.get("host", "127.0.0.1"))
                port = int(p.get("port", DEFAULT_PORT))
                name = str(p.get("hostname") or p.get("name", "Peer"))
                rl.addWidget(QLabel(f"{name}  ({host}:{port})"), 1)

                def _use_peer(_checked=False, h=host, pt=port):
                    send_cards = [c for c in self.cards if c.mode == "send" and not c.is_running]
                    target_card = send_cards[0] if send_cards else self.add_card("send")
                    target_card.smart_chk.setChecked(False)
                    target_card.ip_input.setText(h)
                    target_card.port_input.setText(str(pt))
                    target_card.set_status(f"Selected LAN receiver {h}:{pt}")
                    dlg.accept()

                use_btn = QPushButton("Select Device")
                use_btn.setObjectName("PrimaryRecvBtn")
                use_btn.clicked.connect(_use_peer)
                rl.addWidget(use_btn)
                box_lay.addWidget(row)

            box_lay.addStretch(1)
            scroll.setWidget(box)
            lay.addWidget(scroll, 1)

        close_btn = QPushButton("Close")
        close_btn.clicked.connect(dlg.accept)
        lay.addWidget(close_btn, alignment=Qt.AlignmentFlag.AlignRight)
        dlg.open()

    # ---- Trusted Devices (Ed25519 TOFU) Dialog ----

    def _open_tofu_dialog(self) -> None:
        dlg = QDialog(self)
        dlg.setWindowTitle("Trusted Devices (Ed25519 TOFU)")
        dlg.resize(580, 380)
        lay = QVBoxLayout(dlg)

        hdr = QLabel("Saved Trusted Devices (Verified Once, Trusted Automatically)")
        hdr.setObjectName("CardTitle")
        lay.addWidget(hdr)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        box = QWidget()
        box_lay = QVBoxLayout(box)
        scroll.setWidget(box)
        lay.addWidget(scroll, 1)

        def _populate() -> None:
            while box_lay.count():
                item = box_lay.takeAt(0)
                w = item.widget()
                if w is not None:
                    w.deleteLater()
            try:
                mgr = TOFUManager()
                peers = mgr.list_trusted_peers()
            except Exception as exc:
                err = QLabel(f"Error loading trust store: {exc}")
                box_lay.addWidget(err)
                return

            if not peers:
                empty = QLabel("No trusted devices saved yet.")
                empty.setObjectName("MutedLabel")
                empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
                box_lay.addWidget(empty)
                box_lay.addStretch(1)
                return

            for pid, info in peers.items():
                row = QFrame()
                row.setObjectName("SubPanel")
                rl = QHBoxLayout(row)
                label = info.get("label", "Peer") if isinstance(info, dict) else str(info)[:28] + "..."
                rl.addWidget(QLabel(f"{pid}   |   {label}"), 1)

                rev_btn = QPushButton("Remove")
                rev_btn.setObjectName("DangerBtn")
                rev_btn.clicked.connect(lambda _c=False, target=pid: _revoke(target))
                rl.addWidget(rev_btn)
                box_lay.addWidget(row)
            box_lay.addStretch(1)

        def _revoke(target_id: str) -> None:
            TOFUManager().revoke_trusted_peer(target_id)
            _populate()

        _populate()

        close_btn = QPushButton("Close")
        close_btn.clicked.connect(dlg.accept)
        lay.addWidget(close_btn, alignment=Qt.AlignmentFlag.AlignRight)
        dlg.open()

    # ---- Phone Web Portal Dialog (Async Native on qasync) ----

    def _record_phone_portal_event(self, msg: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        line = f"[{ts}] {msg}"
        self._phone_portal_log.append(line)
        if len(self._phone_portal_log) > 200:
            self._phone_portal_log = self._phone_portal_log[-200:]
        cb = self._phone_feed_cb
        if cb is not None:
            try:
                cb(line)
            except RuntimeError:
                self._phone_feed_cb = None

    async def _ensure_phone_portal_running(self) -> None:
        if WebCompanionPortal is None or self._phone_portal is not None:
            return
        save_dir = _default_downloads_dir()

        def _on_file_received(fname: str, size_b: int):
            mb = size_b / (1024 * 1024)
            msg = f"Received from phone: {fname} ({mb:.2f} MB)"
            self.chat_hub.receive_peer_message("Phone Portal", msg, sender_label="System")
            self._record_phone_portal_event(msg)

        def _on_phone_chat(channel: str, text: str):
            self.chat_hub.handle_phone_bridged_message(channel, text)

        def _get_net_state() -> dict[str, Any]:
            return {"connected_pcs": self.chat_hub.get_connected_peers_snapshot()}

        self._phone_portal = WebCompanionPortal(
            save_dir=save_dir,
            on_file_received=_on_file_received,
            on_chat_message=_on_phone_chat,
            get_network_state=_get_net_state,
            bridge_enabled=self._phone_bridge_enabled,
        )
        res = self._phone_portal.start()
        if inspect.isawaitable(res):
            await res
        self._record_phone_portal_event(f"HTTPS Portal active at {self._phone_portal.url}")
        self._record_phone_portal_event(f"Uploads save to: {save_dir}")
        self.chat_hub._refresh_telemetry_view()

    async def _stop_phone_portal(self) -> None:
        if self._phone_portal is not None:
            portal = self._phone_portal
            self._phone_portal = None
            res = portal.stop()
            if inspect.isawaitable(res):
                await res
            self.chat_hub._refresh_telemetry_view()

    async def _open_phone_portal_dialog(self) -> None:
        if WebCompanionPortal is None:
            QMessageBox.warning(self, "Module Unavailable", "web_portal.py is not available.")
            return

        dlg = QDialog(self)
        dlg.setWindowTitle("HTTPS Phone Portal (PC <-> Phone)")
        dlg.resize(640, 480)
        lay = QVBoxLayout(dlg)

        hdr = QLabel("Local Wi-Fi Phone <-> PC File Transfer & Chat")
        hdr.setObjectName("CardTitle")
        lay.addWidget(hdr)

        feed_box = QTextEdit()
        feed_box.setReadOnly(True)

        await self._ensure_phone_portal_running()
        if self._phone_portal_log:
            feed_box.setPlainText("\n".join(self._phone_portal_log))
        feed_cb = feed_box.append
        self._phone_feed_cb = feed_cb

        def _append_feed(msg: str) -> None:
            self._record_phone_portal_event(msg)

        def _detach_feed(_result: int) -> None:
            if self._phone_feed_cb is feed_cb:
                self._phone_feed_cb = None

        dlg.finished.connect(_detach_feed)
        portal = self._phone_portal

        full_url = getattr(portal, "url", f"https://{get_local_lan_ip()}:8443")
        pin = getattr(portal, "pin", "------")
        fp = getattr(portal, "cert_fingerprint", "Self-Signed TLS")[:24]
        short_url = f"https://{getattr(portal, 'lan_ip', get_local_lan_ip())}:{getattr(portal, 'bound_port', 8443)}/{pin}"

        info_box = QFrame()
        info_box.setObjectName("SubPanel")
        info_row = QHBoxLayout(info_box)
        info_row.setContentsMargins(10, 10, 10, 10)
        info_row.setSpacing(12)

        qr_pix = _make_qr_pixmap(full_url, box_size=4)
        if qr_pix is not None:
            qr_lbl = QLabel()
            qr_lbl.setPixmap(qr_pix)
            qr_lbl.setFixedSize(qr_pix.size())
            qr_lbl.setToolTip("Scan with your phone camera to open the encrypted portal")
            info_row.addWidget(qr_lbl, alignment=Qt.AlignmentFlag.AlignTop)

        info_lbl = QLabel(
            f"Scan QR with your phone camera (same Wi-Fi / Hotspot), or open:\n\n"
            f"Full Link (128-bit Token):  {full_url}\n"
            f"Short Link:  {short_url}   |   Code: {pin}\n"
            f"TLS Cert ID: {fp}\n\n"
            f"First visit in Safari/Chrome: tap 'Advanced -> Proceed' to trust the local certificate."
        )
        info_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        info_lbl.setWordWrap(True)
        info_row.addWidget(info_lbl, 1)
        lay.addWidget(info_box)

        bridge_chk = QCheckBox("Allow phone to see and chat with connected P2P computers (P2P Bridge)")
        bridge_chk.setChecked(self._phone_bridge_enabled)

        def _on_bridge_toggled(checked: bool) -> None:
            self._phone_bridge_enabled = checked
            if self._phone_portal is not None:
                self._phone_portal.bridge_enabled = checked
            _append_feed(
                "P2P Bridge enabled: phone can chat with connected computers."
                if checked
                else "P2P Bridge disabled: phone chat restricted to this Host PC only."
            )

        bridge_chk.toggled.connect(_on_bridge_toggled)
        lay.addWidget(bridge_chk)

        # PC -> Phone File Queue
        share_panel = QFrame()
        share_panel.setObjectName("SubPanel")
        sp_lay = QVBoxLayout(share_panel)
        sp_top = QHBoxLayout()
        sp_top.addWidget(QLabel("Send Files from PC to Phone:"))
        sp_top.addStretch()

        shared_lbl = QLabel("")
        shared_lbl.setObjectName("MutedLabel")
        shared_lbl.setWordWrap(True)

        def _refresh_shared() -> None:
            if portal is None:
                return
            meta = portal.get_shared_files_metadata()
            if not meta:
                shared_lbl.setText("No PC files queued yet. Click '+ Add PC File(s)' to share with your phone.")
            else:
                names = ", ".join(f"{m['name']} ({m['size_mb']} MB)" for m in meta)
                shared_lbl.setText(f"Ready on Phone ({len(meta)}): {names}")

        def _add_pc_files() -> None:
            if portal is None:
                return
            paths, _ = QFileDialog.getOpenFileNames(dlg, "Select File(s) to Share with Phone")
            for p in paths:
                if portal.add_shared_file(p):
                    _append_feed(f"Queued for phone download: {os.path.basename(p)}")
            _refresh_shared()

        def _clear_pc_files() -> None:
            if portal is None:
                return
            portal.clear_shared_files()
            _append_feed("Cleared shared PC files list.")
            _refresh_shared()

        add_btn = QPushButton("+ Add PC File(s)")
        add_btn.setObjectName("PrimaryRecvBtn")
        add_btn.clicked.connect(_add_pc_files)
        sp_top.addWidget(add_btn)

        clr_btn = QPushButton("Clear")
        clr_btn.clicked.connect(_clear_pc_files)
        sp_top.addWidget(clr_btn)

        sp_lay.addLayout(sp_top)
        sp_lay.addWidget(shared_lbl)
        lay.addWidget(share_panel)

        _refresh_shared()
        lay.addWidget(feed_box, 1)

        btn_row = QHBoxLayout()
        copy_btn = QPushButton("Copy Full Link")
        copy_btn.setObjectName("PrimarySendBtn")
        copy_btn.clicked.connect(
            lambda: (QApplication.clipboard().setText(full_url), _append_feed("Copied link to clipboard."))
        )
        btn_row.addWidget(copy_btn)

        chat_btn = QPushButton("Open Phone Chat")
        chat_btn.setObjectName("PurpleBtn")
        chat_btn.clicked.connect(lambda: self.focus_card_chat("Phone Portal"))
        btn_row.addWidget(chat_btn)

        btn_row.addStretch()

        stop_btn = QPushButton("Stop Portal")
        stop_btn.setObjectName("DangerBtn")

        def _on_stop() -> None:
            self.spawn_task(self._stop_phone_portal())
            dlg.accept()

        stop_btn.clicked.connect(_on_stop)
        btn_row.addWidget(stop_btn)

        close_btn = QPushButton("Keep Running & Close")
        close_btn.clicked.connect(dlg.accept)
        btn_row.addWidget(close_btn)
        lay.addLayout(btn_row)

        dlg.open()

    # ---- Network & Optional Blind Relay Settings Dialog ----

    def _load_settings(self) -> None:
        try:
            if _SETTINGS_PATH.exists():
                data = json.loads(_SETTINGS_PATH.read_text(encoding="utf-8"))
                self._relay_addr = str(data.get("relay_addr", ""))
                self._relay_fp = str(data.get("relay_fp", ""))
                self._relay_insecure = bool(data.get("relay_insecure", False))
                self._direct_relay_enabled = bool(data.get("direct_relay_enabled", False))
                saved_theme = str(data.get("theme_mode", "dark")).lower()
                self._theme_mode = "light" if saved_theme == "light" else "dark"

                dpapi_b64 = data.get("relay_access_dpapi")
                if dpapi_b64 and sys.platform == "win32":
                    raw = _dpapi_unprotect(base64.b64decode(dpapi_b64))
                    self._relay_access = raw.decode("utf-8") if raw is not None else ""
                else:
                    self._relay_access = str(data.get("relay_access", ""))
        except Exception as exc:
            logger.debug("Settings load skipped: %s", exc)

    def _save_settings(self) -> None:
        try:
            _SETTINGS_PATH.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            payload: dict[str, Any] = {
                "relay_addr": self._relay_addr,
                "relay_fp": self._relay_fp,
                "relay_insecure": self._relay_insecure,
                "direct_relay_enabled": self._direct_relay_enabled,
                "theme_mode": self._theme_mode,
            }
            if self._relay_access and sys.platform == "win32":
                protected = _dpapi_protect(self._relay_access.encode("utf-8"))
                if protected is not None:
                    payload["relay_access_dpapi"] = base64.b64encode(protected).decode("ascii")
                else:
                    payload["relay_access"] = self._relay_access
            else:
                payload["relay_access"] = self._relay_access

            raw_bytes = json.dumps(payload, indent=2).encode("utf-8")
            fd, tmp_path = tempfile.mkstemp(
                dir=str(_SETTINGS_PATH.parent), prefix=".settings_", suffix=".tmp"
            )
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(raw_bytes)
                    f.flush()
                    os.fsync(f.fileno())
                try:
                    os.chmod(tmp_path, 0o600)
                except OSError as exc:
                    logger.debug("chmod on settings temp skipped: %s", exc)
                for attempt in range(5):
                    try:
                        os.replace(tmp_path, _SETTINGS_PATH)
                        break
                    except PermissionError:
                        if attempt == 4:
                            raise
                        time.sleep(0.05 * (attempt + 1))
            finally:
                if os.path.exists(tmp_path):
                    try:
                        os.remove(tmp_path)
                    except OSError as exc:
                        logger.debug("remove settings temp skipped: %s", exc)
        except Exception as exc:
            logger.debug("Settings save skipped: %s", exc)

    def _open_wan_dialog(self) -> None:
        dlg = QDialog(self)
        dlg.setWindowTitle("Advanced Relay & Network Diagnostics")
        dlg.resize(580, 380)
        lay = QVBoxLayout(dlg)

        hdr = QLabel("Direct connections are always tried first. Relay fallback is off unless enabled here.")
        hdr.setObjectName("CardTitle")
        lay.addWidget(hdr)

        addr_in = QLineEdit(self._relay_addr)
        addr_in.setPlaceholderText("Optional relay host:port (e.g. relay.example.com:9443)")
        access_in = QLineEdit(self._relay_access)
        access_in.setPlaceholderText("Shared relay access token (optional)...")
        fp_in = QLineEdit(self._relay_fp)
        fp_in.setPlaceholderText("64-hex SHA-256 certificate pin (optional)...")

        for label_txt, widget in (
            ("Relay Host:Port:", addr_in),
            ("Relay Token:", access_in),
            ("TLS SHA-256 Pin:", fp_in),
        ):
            r = QHBoxLayout()
            l = QLabel(label_txt)
            l.setFixedWidth(130)
            r.addWidget(l)
            r.addWidget(widget, 1)
            lay.addLayout(r)

        insec_chk = QCheckBox("Plain TCP to Relay (--relay-insecure; payload remains end-to-end encrypted)")
        insec_chk.setChecked(self._relay_insecure)
        lay.addWidget(insec_chk)
        direct_relay_chk = QCheckBox("Allow this relay as a fallback for Direct WAN")
        direct_relay_chk.setToolTip("Direct connection methods are always tried before this relay.")
        direct_relay_chk.setChecked(self._direct_relay_enabled)
        lay.addWidget(direct_relay_chk)

        probe_lbl = QLabel("Click 'Check My Network' to inspect LAN IPv4, Global IPv6, and NAT Type.")
        probe_lbl.setObjectName("MutedLabel")
        probe_lbl.setWordWrap(True)
        lay.addWidget(probe_lbl)

        lay.addStretch(1)

        async def _probe_coro() -> None:
            probe_lbl.setText("Checking local interfaces and STUN/IPv6 paths...")
            self.refresh_local_ip_header()
            v4s = ", ".join(await asyncio.to_thread(get_lan_ipv4_list))
            v6s = ", ".join(await asyncio.to_thread(get_global_ipv6_list)) or "None"
            nat_txt = "Direct / Smart-WAN Ready"
            if probe_nat_profile is not None:
                try:
                    prof = await probe_nat_profile()
                    nat_txt = f"{prof.nat_type} (Public IPv4: {prof.public_ip or 'N/A'})"
                except Exception as exc:
                    logger.debug("STUN probe skipped: %s", exc)
            probe_lbl.setText(f"LAN IPv4: {v4s}\nGlobal IPv6: {v6s}\nNAT Profile: {nat_txt}")

        def _save() -> None:
            addr_clean = addr_in.text().strip()
            if direct_relay_chk.isChecked() and not addr_clean:
                QMessageBox.warning(
                    dlg,
                    "Relay Address Required",
                    "Enter a custom relay address before enabling relay fallback.",
                )
                return
            if addr_clean.lower().startswith("stun."):
                QMessageBox.warning(
                    dlg,
                    "Invalid Relay Address",
                    "A STUN server (stun.*) cannot be used as a TCP Blind Relay.\n"
                    "Leave the field blank for automatic Zero-Server Smart-WAN.",
                )
                return
            self._relay_addr = addr_clean
            self._relay_access = access_in.text().strip()
            self._relay_fp = fp_in.text().strip()
            self._relay_insecure = insec_chk.isChecked()
            self._direct_relay_enabled = direct_relay_chk.isChecked()
            self._save_settings()
            dlg.accept()

        btn_row = QHBoxLayout()
        probe_btn = QPushButton("Check My Network")
        probe_btn.setObjectName("AccentBtn")
        probe_btn.clicked.connect(lambda: self.spawn_task(_probe_coro()))
        btn_row.addWidget(probe_btn)

        def _copy_firewall_cmd() -> None:
            ps_cmd = (
                f'New-NetFirewallRule -DisplayName "P2P ZeroTrust TCP" -Direction Inbound -Protocol TCP -LocalPort {DEFAULT_PORT} -Action Allow; '
                f'New-NetFirewallRule -DisplayName "P2P ZeroTrust UDP" -Direction Inbound -Protocol UDP -LocalPort 9996-{DISCOVERY_UDP_PORT} -Action Allow'
            )
            QApplication.clipboard().setText(ps_cmd)
            probe_lbl.setText(
                "Copied Windows Firewall PowerShell commands to clipboard!\n"
                "Run PowerShell as Administrator and paste to allow LAN/Hotspot transfers on Public Wi-Fi."
            )

        fw_btn = QPushButton("Copy Firewall Rules")
        fw_btn.clicked.connect(_copy_firewall_cmd)
        btn_row.addWidget(fw_btn)

        btn_row.addStretch()

        save_btn = QPushButton("Save Settings")
        save_btn.setObjectName("PrimaryRecvBtn")
        save_btn.clicked.connect(_save)
        btn_row.addWidget(save_btn)

        cancel_btn = QPushButton("Cancel")
        cancel_btn.clicked.connect(dlg.reject)
        btn_row.addWidget(cancel_btn)
        lay.addLayout(btn_row)

        dlg.open()

    # ---- Clean Async Shutdown ----

    def closeEvent(self, event) -> None:
        self.chat_hub.stop_standalone_chat()
        for card in list(self.cards):
            if card.is_running:
                card.stop_session()
        if self.closed_event is not None and not self.closed_event.is_set():
            self.closed_event.set()
        event.accept()

    async def shutdown_async(self) -> None:
        """Gracefully stop phone portal, cancel tasks, and drain Windows IOCP accept callbacks."""
        await self._stop_phone_portal()
        current = asyncio.current_task()
        pending = [
            t for t in list(self._background_tasks)
            if not t.done() and t is not current
        ]
        for t in pending:
            t.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)

        # Drain Windows IocpProactor cancelled AcceptEx / accept_coro tasks while loop is still running
        for _ in range(5):
            await asyncio.sleep(0.02)
            stragglers = [
                t for t in asyncio.all_tasks()
                if t is not current and not t.done()
            ]
            if not stragglers:
                break
            for t in stragglers:
                t.cancel()
            await asyncio.gather(*stragglers, return_exceptions=True)


def main() -> None:
    QLocale.setDefault(QLocale.c())
    app = QApplication(sys.argv)
    app.setWindowIcon(QIcon(str(_asset_path("p2sfer_logo.png"))))
    app.setQuitOnLastWindowClosed(False)
    loop = qasync.QEventLoop(app)
    asyncio.set_event_loop(loop)

    window = P2PPrivacyApp()

    async def _run_app() -> None:
        window.closed_event = asyncio.Event()
        window.show()
        await window.closed_event.wait()
        await window.shutdown_async()

    try:
        with loop:
            loop.run_until_complete(_run_app())
    finally:
        app.quit()


if __name__ == "__main__":
    main()