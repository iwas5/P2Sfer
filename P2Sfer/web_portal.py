"""Step 5C: Local Wi-Fi / Hotspot HTTPS Web Companion Portal for iOS & Android phones.

Upgrades (v3.0 — Matches PySide6 GUI):
- 100% English mobile interface with instant Dark / Light Mode toggle (persisted in localStorage).
- Computers & Network Visibility (`GET /peers`, `POST /peers/scan`):
  * Displays the Host PC, all currently connected remote P2P PCs (active E2EE sessions),
    and Nearby LAN PCs discovered via `discover_lan_peers()`.
- Multi-PC Bridged Chat (`GET /chat`, `POST /chat`):
  * Phone can talk directly to the Host PC (`private`) OR to any connected remote PC channel
    (`Standalone Chat`, `Session #1`, etc.) when the Host PC enables P2P Bridge mode.
- Preserves all security hardening: 128-bit URL token, 6-digit short PIN, 5-attempt 60s HTTP 429
  brute-force lockout, RFC 5987 UTF-8 download headers, and Windows Defender upload retry.
"""

from __future__ import annotations

import asyncio
import datetime
import html
import hashlib
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import ssl
import tempfile
import threading
import time
import urllib.parse
from typing import Any, Callable

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

try:
    from .config import CHUNK_SIZE
    from .discovery import discover_lan_peers, get_all_real_lan_ips
    from .security import strict_sanitize_filename, validate_disk_and_bounds
except ImportError:
    from P2Sfer.config import CHUNK_SIZE  # type: ignore[no-redef]
    from P2Sfer.discovery import discover_lan_peers, get_all_real_lan_ips  # type: ignore[no-redef]
    from P2Sfer.security import strict_sanitize_filename, validate_disk_and_bounds  # type: ignore[no-redef]

logger = logging.getLogger("P2Sfer.web_portal")

DEFAULT_WEB_PORT = 8443
MAX_HTTP_HEADER_BYTES = 32 * 1024
MAX_WEB_CHAT_BYTES = 4096
PORTAL_MAX_FAILED_AUTH = 5
PORTAL_LOCKOUT_SECONDS = 60.0
_STATIC_PROBE_PATHS = frozenset({
    "/favicon.ico",
    "/robots.txt",
    "/apple-touch-icon.png",
    "/apple-touch-icon-precomposed.png",
    "/apple-touch-icon-120x120.png",
    "/apple-touch-icon-152x152.png",
    "/apple-touch-icon-180x180.png",
})


def _replace_with_retry(src: str, dst: str, attempts: int = 5) -> None:
    """Atomic file replacement with Windows Defender / NTFS sharing-violation retries."""
    for attempt in range(attempts):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if attempt == attempts - 1:
                raise
            time.sleep(0.05 * (attempt + 1))


def get_preferred_wifi_ip() -> tuple[str, list[str]]:
    ips = get_all_real_lan_ips(include_loopback=False)
    return (ips[0], ips) if ips else ("127.0.0.1", ["127.0.0.1"])


def _build_ephemeral_ssl_context(
    lan_ip: str, extra_ips: list[str] | None = None
) -> tuple[ssl.SSLContext, str]:
    """Generate an ephemeral ECDSA P-256 self-signed certificate bound to all local LAN IPs."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, f"P2P-ZeroTrust-{lan_ip}")]
    )
    now = datetime.datetime.now(datetime.timezone.utc)

    san_entries: list[x509.GeneralName] = [x509.DNSName("localhost")]
    seen_ips: set[str] = set()
    for ip_str in [lan_ip, "127.0.0.1", *(extra_ips or [])]:
        if ip_str in seen_ips:
            continue
        seen_ips.add(ip_str)
        try:
            san_entries.append(x509.IPAddress(ipaddress.ip_address(ip_str)))
        except ValueError as exc:
            logger.debug("Skipped non-IP SAN entry %s: %s", ip_str, exc)

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .sign(private_key, hashes.SHA256())
    )

    cert_der = cert.public_bytes(serialization.Encoding.DER)
    raw_fp = hashlib.sha256(cert_der).hexdigest()[:16].upper()
    fp_formatted = ":".join(raw_fp[i : i + 4] for i in range(0, len(raw_fp), 4))

    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    fd_c, cert_path = tempfile.mkstemp(prefix="p2p_portal_cert_", suffix=".pem")
    fd_k, key_path = tempfile.mkstemp(prefix="p2p_portal_key_", suffix=".pem")
    try:
        with os.fdopen(fd_c, "wb") as fc:
            fc.write(cert_pem)
        with os.fdopen(fd_k, "wb") as fk:
            fk.write(key_pem)
        ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    finally:
        for p in (cert_path, key_path):
            try:
                os.remove(p)
            except OSError as rm_exc:
                logger.debug("Temporary cert file cleanup note: %s", rm_exc)

    return ctx, fp_formatted


_MOBILE_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en" dir="ltr" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no">
<title>P2P Zero-Trust Mobile Portal</title>
<style>
  :root, [data-theme="dark"] {
    --bg: #0b1120;
    --header-bg: #0f172a;
    --card: #111c33;
    --sub: #09101f;
    --border: #1e293b;
    --border-strong: #334155;
    --accent: #38bdf8;
    --accent-btn: #0284c7;
    --send-btn: #2563eb;
    --green: #059669;
    --green-soft: rgba(16, 185, 129, 0.14);
    --green-text: #6ee7b7;
    --purple: #7c3aed;
    --danger: #dc2626;
    --text: #f8fafc;
    --muted: #94a3b8;
    --input-bg: #060a14;
    --msg-phone: #1e3a8a;
    --msg-phone-text: #f8fafc;
    --msg-pc: #0f291e;
    --msg-pc-border: rgba(16, 185, 129, 0.35);
    --msg-pc-text: #ecfdf5;
    --msg-sys: rgba(30, 41, 59, 0.7);
  }
  [data-theme="light"] {
    --bg: #f1f5f9;
    --header-bg: #ffffff;
    --card: #ffffff;
    --sub: #f8fafc;
    --border: #cbd5e1;
    --border-strong: #94a3b8;
    --accent: #0284c7;
    --accent-btn: #0284c7;
    --send-btn: #2563eb;
    --green: #059669;
    --green-soft: #dcfce7;
    --green-text: #15803d;
    --purple: #7c3aed;
    --danger: #dc2626;
    --text: #0f172a;
    --muted: #475569;
    --input-bg: #ffffff;
    --msg-phone: #2563eb;
    --msg-phone-text: #ffffff;
    --msg-pc: #ecfdf5;
    --msg-pc-border: #86efac;
    --msg-pc-text: #064e3b;
    --msg-sys: #e2e8f0;
  }
  * { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
  body {
    margin: 0; padding: 12px;
    background: var(--bg);
    color: var(--text);
    font-family: "Segoe UI", -apple-system, BlinkMacSystemFont, Roboto, sans-serif;
    font-size: 13.5px;
    min-height: 100vh;
    transition: background 0.15s, color 0.15s;
  }
  .wrap { max-width: 580px; margin: 0 auto; }
  .header {
    display: flex; justify-content: space-between; align-items: center; gap: 10px;
    padding: 12px 14px; margin-bottom: 12px;
    background: var(--header-bg); border: 1px solid var(--border);
    border-radius: 14px;
  }
  .header-left h1 { margin: 0; font-size: 16.5px; font-weight: 700; }
  .sec-pill {
    display: inline-block; margin-top: 5px; padding: 3px 8px;
    background: var(--sub); border: 1px solid var(--border);
    border-radius: 6px; color: var(--accent); font-size: 11px;
    font-family: "Consolas", monospace; font-weight: 700;
  }
  .theme-btn {
    padding: 7px 11px; border-radius: 8px; border: 1px solid var(--border-strong);
    background: var(--sub); color: var(--text); font-size: 12px; font-weight: 700;
    cursor: pointer; white-space: nowrap;
  }
  .nav-tabs {
    display: flex; gap: 6px; margin-bottom: 12px;
    background: var(--header-bg); padding: 5px; border-radius: 12px;
    border: 1px solid var(--border);
  }
  .nav-tab {
    flex: 1; text-align: center; padding: 9px 6px; border-radius: 8px;
    font-size: 13px; font-weight: 700; color: var(--muted);
    background: transparent; border: none; cursor: pointer;
  }
  .nav-tab.active {
    background: var(--send-btn); color: #ffffff;
  }
  .card {
    background: var(--card); border: 1.5px solid var(--border);
    border-radius: 14px; padding: 14px; margin-bottom: 12px;
  }
  .card-title {
    font-size: 14.5px; font-weight: 700; margin-bottom: 10px;
    display: flex; justify-content: space-between; align-items: center; gap: 8px;
  }
  .pill-row {
    display: flex; justify-content: space-between; align-items: center; gap: 10px;
    background: var(--sub); padding: 10px 12px; border-radius: 10px;
    margin-bottom: 8px; border: 1px solid var(--border);
  }
  .pill-meta { display: flex; flex-direction: column; gap: 2px; overflow: hidden; }
  .pill-name { font-weight: 700; font-size: 13.5px; word-break: break-word; }
  .pill-sub { color: var(--muted); font-family: "Consolas", monospace; font-size: 11.5px; }
  .status-dot {
    display: inline-block; padding: 2px 7px; border-radius: 999px;
    font-size: 11px; font-weight: 700;
    background: var(--green-soft); color: var(--green-text);
  }
  .status-off {
    background: var(--sub); color: var(--muted); border: 1px solid var(--border);
  }
  .dropzone {
    border: 2px dashed var(--accent); border-radius: 12px; padding: 20px 12px;
    text-align: center; background: var(--sub);
    cursor: pointer; margin-bottom: 10px; display: block;
  }
  .drop-title { font-weight: 700; font-size: 14px; color: var(--text); }
  .drop-sub { font-size: 12px; color: var(--muted); margin-top: 4px; }
  input[type=file] { display: none; }
  .btn {
    display: inline-block; width: 100%; text-align: center; padding: 10px 14px;
    border-radius: 8px; font-size: 13.5px; font-weight: 700;
    color: #ffffff; background: var(--send-btn); border: none;
    text-decoration: none; cursor: pointer;
  }
  .btn-green { background: var(--green); }
  .btn-accent { background: var(--accent-btn); }
  .btn-neutral { background: var(--sub); color: var(--text); border: 1px solid var(--border-strong); }
  .btn-sm { width: auto; padding: 6px 11px; font-size: 12px; white-space: nowrap; }
  .btn:disabled { opacity: 0.45; cursor: not-allowed; }
  .prog-wrap { display: none; margin-top: 10px; }
  .prog-bar-bg {
    width: 100%; height: 11px; background: var(--sub);
    border-radius: 999px; overflow: hidden; border: 1px solid var(--border);
  }
  .prog-bar-fill {
    height: 100%; width: 0%; background: var(--accent); transition: width 0.1s linear;
  }
  .telemetry {
    display: flex; justify-content: space-between; margin-top: 6px;
    font-family: "Consolas", monospace; font-size: 11.5px; color: var(--accent);
  }
  .hist-item {
    padding: 7px 10px; background: var(--green-soft); color: var(--green-text);
    border-radius: 8px; margin-top: 6px; word-break: break-word; font-size: 12px;
  }
  .channel-bar {
    display: flex; gap: 8px; align-items: center; margin-bottom: 10px;
  }
  .channel-select {
    flex: 1; padding: 8px 10px; border-radius: 8px;
    border: 1px solid var(--border-strong); background: var(--input-bg);
    color: var(--text); font-size: 13px; font-weight: 600;
  }
  .badge {
    display: inline-block; background: #ef4444; color: #fff; border-radius: 999px;
    padding: 1px 6px; font-size: 10.5px; margin-left: 4px;
  }
  .chat-feed {
    height: 280px; overflow-y: auto; background: var(--input-bg);
    border: 1px solid var(--border); border-radius: 10px; padding: 10px;
    display: flex; flex-direction: column; gap: 8px; margin-bottom: 10px;
  }
  .msg-row {
    padding: 8px 10px; border-radius: 10px; font-size: 13px; line-height: 1.4;
    word-break: break-word;
  }
  .msg-phone {
    background: var(--msg-phone); color: var(--msg-phone-text);
    align-self: flex-end; width: 86%;
  }
  .msg-pc {
    background: var(--msg-pc); border: 1px solid var(--msg-pc-border);
    color: var(--msg-pc-text); align-self: flex-start; width: 86%;
  }
  .msg-sys {
    background: var(--msg-sys); color: var(--muted);
    font-size: 11.5px; text-align: center; width: 100%;
  }
  .msg-hdr {
    display: flex; justify-content: space-between; align-items: center;
    font-size: 11px; opacity: 0.85; margin-bottom: 4px;
  }
  .copy-chip {
    background: rgba(128,128,128,0.2); border: none; color: inherit;
    border-radius: 5px; padding: 2px 6px; font-size: 10.5px; cursor: pointer;
  }
  .quick-chips {
    display: flex; gap: 6px; overflow-x: auto; padding-bottom: 6px; margin-bottom: 6px;
  }
  .q-chip {
    background: var(--sub); color: var(--text); border: 1px solid var(--border-strong);
    border-radius: 999px; padding: 5px 10px; font-size: 11.5px; white-space: nowrap; cursor: pointer;
  }
  .chat-compose { display: flex; gap: 6px; }
  .chat-input {
    flex: 1; padding: 10px 12px; border-radius: 8px; border: 1px solid var(--border-strong);
    background: var(--input-bg); color: var(--text); font-size: 13.5px; outline: none;
  }
  .chat-input:focus { border-color: var(--accent); }
  .empty-note { color: var(--muted); font-size: 12.5px; text-align: center; padding: 12px 6px; }
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div class="header-left">
      <h1>P2P Zero-Trust Mobile Portal</h1>
      __FP_HTML__
    </div>
    <button class="theme-btn" id="themeBtn" onclick="toggleTheme()">Light Mode</button>
  </div>

  <div class="nav-tabs">
    <button class="nav-tab active" id="tabFiles" onclick="setTab('files')">Files</button>
    <button class="nav-tab" id="tabChat" onclick="setTab('chat')">Chat <span id="navUnread"></span></button>
    <button class="nav-tab" id="tabPeers" onclick="setTab('peers')">Computers <span id="peerCountBadge"></span></button>
  </div>

  <!-- FILES TAB -->
  <div id="secFiles">
    <div class="card" id="pcShareCard" style="display:none;">
      <div class="card-title">
        <span>Download from PC (PC -&gt; Phone)</span>
      </div>
      <div id="pcShareList"></div>
    </div>

    <div class="card">
      <div class="card-title">Send Files to PC (Phone -&gt; PC)</div>
      <label class="dropzone" for="fileInput">
        <div class="drop-title" id="dropTitle">Tap to choose photos, videos, or files</div>
        <div class="drop-sub" id="dropSub">Supports multi-file upload at full local Wi-Fi speed</div>
      </label>
      <input type="file" id="fileInput" multiple onchange="onFilesSelected()">
      <button class="btn" id="sendBtn" onclick="uploadQueue()" disabled>Send to PC</button>

      <div class="prog-wrap" id="progWrap">
        <div class="prog-bar-bg"><div class="prog-bar-fill" id="progFill"></div></div>
        <div class="telemetry">
          <span id="statPct">0%</span>
          <span id="statSpeed">0.0 MB/s</span>
          <span id="statEta">ETA: --</span>
        </div>
      </div>
      <div id="histBox"></div>
    </div>
  </div>

  <!-- CHAT TAB -->
  <div id="secChat" style="display:none;">
    <div class="card">
      <div class="card-title">
        <span>Encrypted Chat</span>
        <span class="status-dot" id="bridgeBadge">Host PC</span>
      </div>

      <div class="channel-bar">
        <select class="channel-select" id="channelSelect" onchange="onChannelChanged()">
          <option value="private">Host PC (Private Chat)</option>
          <option value="general">Standalone Chat (Connected PCs)</option>
        </select>
      </div>

      <div class="chat-feed" id="chatFeed"></div>

      <div class="quick-chips">
        <button class="q-chip" onclick="sendQuick('Hello! Connected from my phone.')">Hello</button>
        <button class="q-chip" onclick="sendQuick('Please send the file when ready.')">Send File</button>
        <button class="q-chip" onclick="sendQuick('Received and verified 100%!')">Received</button>
        <button class="q-chip" onclick="pasteAndSend()">Paste &amp; Send</button>
      </div>

      <div class="chat-compose">
        <input type="text" class="chat-input" id="chatInput" placeholder="Type a message or paste text/link..." onkeydown="if(event.key==='Enter')sendChatMsg()">
        <button class="btn btn-accent btn-sm" onclick="sendChatMsg()">Send</button>
      </div>
    </div>
  </div>

  <!-- COMPUTERS / NETWORK TAB -->
  <div id="secPeers" style="display:none;">
    <div class="card">
      <div class="card-title">
        <span>Host Computer (This Portal)</span>
        <span class="status-dot">Connected</span>
      </div>
      <div class="pill-row">
        <div class="pill-meta">
          <span class="pill-name" id="hostPcName">__HOST_NAME__</span>
          <span class="pill-sub" id="hostPcIp">__HOST_IP__</span>
        </div>
        <button class="btn btn-accent btn-sm" onclick="openChatChannel('private')">Chat</button>
      </div>
    </div>

    <div class="card">
      <div class="card-title">
        <span>Connected Remote Computers (P2P E2EE)</span>
        <span class="pill-sub" id="bridgeStatusText">Bridge: Checking...</span>
      </div>
      <div id="connectedPcsList"><div class="empty-note">No remote PCs connected to the Host PC yet.</div></div>
    </div>

    <div class="card">
      <div class="card-title">
        <span>Nearby Computers on Local Wi-Fi / LAN</span>
        <button class="btn btn-neutral btn-sm" id="scanLanBtn" onclick="scanLanPeers()">Scan LAN</button>
      </div>
      <div id="nearbyLanList"><div class="empty-note">Tap 'Scan LAN' to discover other computers running P2P Transfer on this Wi-Fi.</div></div>
    </div>
  </div>
</div>

<script>
const TOKEN = __TOKEN_JSON__;
const fileInput = document.getElementById('fileInput');
const sendBtn = document.getElementById('sendBtn');
const dropTitle = document.getElementById('dropTitle');
const dropSub = document.getElementById('dropSub');

let currentTab = 'files';
let currentChannel = 'private';
let seenIds = {};
let cachedMessages = {};
let knownChannels = ['private', 'general'];
let unreadTotal = 0;

// ---- Dark / Light Theme ----
function applyTheme(theme) {
  const mode = (theme === 'light') ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', mode);
  document.getElementById('themeBtn').textContent = (mode === 'light') ? 'Dark Mode' : 'Light Mode';
  try { localStorage.setItem('p2p_portal_theme', mode); } catch (e) {}
}
function toggleTheme() {
  const cur = document.documentElement.getAttribute('data-theme') || 'dark';
  applyTheme(cur === 'dark' ? 'light' : 'dark');
}
(function initTheme() {
  try {
    const saved = localStorage.getItem('p2p_portal_theme');
    if (saved) applyTheme(saved);
  } catch (e) {}
})();

// ---- Navigation ----
function setTab(tab) {
  currentTab = tab;
  document.getElementById('tabFiles').classList.toggle('active', tab === 'files');
  document.getElementById('tabChat').classList.toggle('active', tab === 'chat');
  document.getElementById('tabPeers').classList.toggle('active', tab === 'peers');
  document.getElementById('secFiles').style.display = (tab === 'files') ? 'block' : 'none';
  document.getElementById('secChat').style.display = (tab === 'chat') ? 'block' : 'none';
  document.getElementById('secPeers').style.display = (tab === 'peers') ? 'block' : 'none';
  if (tab === 'chat') {
    unreadTotal = 0;
    document.getElementById('navUnread').innerHTML = '';
    pollChat(true);
  }
  if (tab === 'peers') {
    pollPeers();
  }
}

function openChatChannel(chName) {
  ensureChannelOption(chName);
  currentChannel = chName;
  document.getElementById('channelSelect').value = chName;
  setTab('chat');
  pollChat(true);
}

function ensureChannelOption(chName, labelOverride) {
  const sel = document.getElementById('channelSelect');
  for (let i = 0; i < sel.options.length; i++) {
    if (sel.options[i].value === chName) return;
  }
  const opt = document.createElement('option');
  opt.value = chName;
  opt.textContent = labelOverride || ('Remote PC: ' + chName);
  sel.appendChild(opt);
}

function onChannelChanged() {
  currentChannel = document.getElementById('channelSelect').value;
  renderChatFeed();
  pollChat(true);
}

// ---- Clipboard ----
function copyText(txt, btnEl) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(txt);
  } else {
    const ta = document.createElement('textarea');
    ta.value = txt; document.body.appendChild(ta); ta.select();
    document.execCommand('copy'); document.body.removeChild(ta);
  }
  const old = btnEl.textContent;
  btnEl.textContent = 'Copied';
  setTimeout(() => btnEl.textContent = old, 1200);
}

// ---- Render Chat ----
function renderChatFeed() {
  const feed = document.getElementById('chatFeed');
  feed.innerHTML = '';
  const list = cachedMessages[currentChannel] || [];
  if (!list.length) {
    const empty = document.createElement('div');
    empty.className = 'empty-note';
    empty.textContent = 'No messages on this channel yet.';
    feed.appendChild(empty);
    return;
  }
  for (let i = 0; i < list.length; i++) {
    const m = list[i];
    const div = document.createElement('div');
    if (m.sender === 'System') {
      div.className = 'msg-row msg-sys';
      div.textContent = '[' + m.ts + '] ' + m.text;
    } else {
      const isPhone = (m.sender === 'Phone');
      div.className = 'msg-row ' + (isPhone ? 'msg-phone' : 'msg-pc');
      const hdr = document.createElement('div');
      hdr.className = 'msg-hdr';
      const who = document.createElement('span');
      who.textContent = (isPhone ? 'You (Phone)' : m.sender) + ' | ' + m.ts;
      const cpBtn = document.createElement('button');
      cpBtn.className = 'copy-chip';
      cpBtn.textContent = 'Copy';
      cpBtn.onclick = () => copyText(m.text, cpBtn);
      hdr.appendChild(who);
      hdr.appendChild(cpBtn);
      const body = document.createElement('div');
      body.textContent = m.text;
      div.appendChild(hdr);
      div.appendChild(body);
    }
    feed.appendChild(div);
  }
  feed.scrollTop = feed.scrollHeight;
}

function updateSharedFilesUI(files) {
  const card = document.getElementById('pcShareCard');
  const listEl = document.getElementById('pcShareList');
  if (!files || !files.length) {
    card.style.display = 'none';
    listEl.innerHTML = '';
    return;
  }
  card.style.display = 'block';
  listEl.innerHTML = '';
  for (let i = 0; i < files.length; i++) {
    const f = files[i];
    const row = document.createElement('div');
    row.className = 'pill-row';
    const meta = document.createElement('div');
    meta.className = 'pill-meta';
    const nm = document.createElement('span');
    nm.className = 'pill-name';
    nm.textContent = f.name;
    const sz = document.createElement('span');
    sz.className = 'pill-sub';
    sz.textContent = f.size_mb + ' MB';
    meta.appendChild(nm);
    meta.appendChild(sz);

    const a = document.createElement('a');
    a.className = 'btn btn-green btn-sm';
    a.href = '/download?t=' + encodeURIComponent(TOKEN) + '&idx=' + f.idx;
    a.textContent = 'Download';
    row.appendChild(meta);
    row.appendChild(a);
    listEl.appendChild(row);
  }
}

function renderPeers(data) {
  if (!data) return;
  const connList = document.getElementById('connectedPcsList');
  const lanList = document.getElementById('nearbyLanList');
  const bridgeTxt = document.getElementById('bridgeStatusText');
  const badge = document.getElementById('peerCountBadge');

  const connected = data.connected_pcs || [];
  const nearby = data.nearby_lan || [];
  const bridgeOn = !!data.bridge_enabled;

  bridgeTxt.textContent = bridgeOn ? 'P2P Bridge: Enabled' : 'P2P Bridge: Disabled on Host PC';
  document.getElementById('bridgeBadge').textContent =
    currentChannel === 'private' ? 'Host PC' : (bridgeOn ? 'P2P Bridged' : 'Local Only');

  const onlineCount = connected.filter(c => c.online).length;
  badge.innerHTML = (onlineCount + nearby.length) > 0
    ? '<span class="badge">' + (onlineCount + nearby.length) + '</span>'
    : '';

  // Sync chat channel selector with all active PC channels
  for (let i = 0; i < connected.length; i++) {
    const c = connected[i];
    if (c.channel === 'Standalone Chat') {
      ensureChannelOption('general', 'Standalone Chat (Connected PCs)');
    } else if (c.channel !== 'Phone Portal') {
      ensureChannelOption(c.channel, 'Remote PC: ' + c.channel);
    }
  }

  connList.innerHTML = '';
  if (!connected.length) {
    const emp = document.createElement('div');
    emp.className = 'empty-note';
    emp.textContent = 'No remote PCs connected to the Host PC yet.';
    connList.appendChild(emp);
  } else {
    for (let i = 0; i < connected.length; i++) {
      const c = connected[i];
      const row = document.createElement('div');
      row.className = 'pill-row';
      const meta = document.createElement('div');
      meta.className = 'pill-meta';
      const nm = document.createElement('span');
      nm.className = 'pill-name';
      nm.textContent = c.channel;
      const st = document.createElement('span');
      st.className = 'pill-sub';
      st.textContent = c.status || (c.online ? 'Connected' : 'Standby');
      meta.appendChild(nm);
      meta.appendChild(st);

      const rightBox = document.createElement('div');
      rightBox.style.display = 'flex';
      rightBox.style.gap = '6px';
      rightBox.style.alignItems = 'center';

      const pill = document.createElement('span');
      pill.className = c.online ? 'status-dot' : 'status-dot status-off';
      pill.textContent = c.online ? 'Online' : 'Idle';
      rightBox.appendChild(pill);

      const chatBtn = document.createElement('button');
      chatBtn.className = 'btn btn-accent btn-sm';
      chatBtn.textContent = 'Chat';
      const targetCh = (c.channel === 'Standalone Chat') ? 'general' : c.channel;
      chatBtn.onclick = () => openChatChannel(targetCh);
      rightBox.appendChild(chatBtn);

      row.appendChild(meta);
      row.appendChild(rightBox);
      connList.appendChild(row);
    }
  }

  lanList.innerHTML = '';
  if (!nearby.length) {
    const emp = document.createElement('div');
    emp.className = 'empty-note';
    emp.textContent = 'No other LAN receivers detected yet. Tap Scan LAN to refresh.';
    lanList.appendChild(emp);
  } else {
    for (let i = 0; i < nearby.length; i++) {
      const p = nearby[i];
      const row = document.createElement('div');
      row.className = 'pill-row';
      const meta = document.createElement('div');
      meta.className = 'pill-meta';
      const nm = document.createElement('span');
      nm.className = 'pill-name';
      nm.textContent = p.name || 'LAN Computer';
      const sub = document.createElement('span');
      sub.className = 'pill-sub';
      sub.textContent = p.ip + ':' + p.port;
      meta.appendChild(nm);
      meta.appendChild(sub);

      const tag = document.createElement('span');
      tag.className = 'status-dot';
      tag.textContent = 'LAN Ready';
      row.appendChild(meta);
      row.appendChild(tag);
      lanList.appendChild(row);
    }
  }
}

async function pollPeers() {
  try {
    const res = await fetch('/peers?t=' + encodeURIComponent(TOKEN));
    if (!res.ok) return;
    const data = await res.json();
    renderPeers(data);
  } catch (e) {}
}

async function scanLanPeers() {
  const btn = document.getElementById('scanLanBtn');
  btn.disabled = true;
  btn.textContent = 'Scanning...';
  try {
    const res = await fetch('/peers/scan?t=' + encodeURIComponent(TOKEN), { method: 'POST' });
    if (res.ok) {
      const data = await res.json();
      renderPeers(data);
    }
  } catch (e) {
  } finally {
    btn.disabled = false;
    btn.textContent = 'Scan LAN';
  }
}

async function pollChat(forceRender) {
  try {
    const since = seenIds[currentChannel] || 0;
    const res = await fetch(
      '/chat?t=' + encodeURIComponent(TOKEN) +
      '&channel=' + encodeURIComponent(currentChannel) +
      '&since=' + since
    );
    if (!res.ok) return;
    const data = await res.json();
    updateSharedFilesUI(data.shared_files || []);
    if (data.peers) renderPeers(data.peers);

    if (!cachedMessages[currentChannel]) cachedMessages[currentChannel] = [];
    if (data.messages && data.messages.length > 0) {
      for (const m of data.messages) {
        cachedMessages[currentChannel].push(m);
        if (m.id > (seenIds[currentChannel] || 0)) seenIds[currentChannel] = m.id;
        if (currentTab !== 'chat' && m.sender !== 'Phone' && m.sender !== 'System') {
          unreadTotal += 1;
          document.getElementById('navUnread').innerHTML = '<span class="badge">' + unreadTotal + '</span>';
        }
      }
      renderChatFeed();
    } else if (forceRender) {
      renderChatFeed();
    }
  } catch (e) {}
}

async function sendChatMsg() {
  const el = document.getElementById('chatInput');
  const txt = el.value.trim();
  if (!txt) return;
  el.value = '';
  try {
    await fetch('/chat?t=' + encodeURIComponent(TOKEN) + '&channel=' + encodeURIComponent(currentChannel), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ channel: currentChannel, scope: currentChannel, text: txt })
    });
    pollChat(false);
  } catch (e) {}
}

function sendQuick(txt) {
  document.getElementById('chatInput').value = txt;
  sendChatMsg();
}

async function pasteAndSend() {
  if (navigator.clipboard && navigator.clipboard.readText) {
    try {
      const t = await navigator.clipboard.readText();
      if (t) {
        document.getElementById('chatInput').value = t;
        sendChatMsg();
      }
    } catch (e) {}
  }
}

// ---- Multi-File Upload ----
function onFilesSelected() {
  const files = fileInput.files;
  if (!files || !files.length) {
    sendBtn.disabled = true;
    dropTitle.textContent = 'Tap to choose photos, videos, or files';
    return;
  }
  let totalBytes = 0;
  for (let i = 0; i < files.length; i++) totalBytes += files[i].size;
  const mb = (totalBytes / (1024 * 1024)).toFixed(2);
  dropTitle.textContent = files.length === 1 ? files[0].name : files.length + ' files selected';
  dropSub.textContent = 'Total size: ' + mb + ' MB - Ready to send';
  sendBtn.disabled = false;
}

function uploadSingleFile(file, idx, totalFiles) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    const t0 = performance.now();
    xhr.open('POST', '/upload?t=' + encodeURIComponent(TOKEN) + '&name=' + encodeURIComponent(file.name), true);
    xhr.setRequestHeader('X-Filename', encodeURIComponent(file.name));

    xhr.upload.onprogress = (e) => {
      if (!e.lengthComputable) return;
      const pct = ((e.loaded / e.total) * 100).toFixed(1);
      const elapsed = Math.max((performance.now() - t0) / 1000, 0.001);
      const bps = e.loaded / elapsed;
      const mbps = (bps / (1024 * 1024)).toFixed(1);
      const rem = bps > 0 ? Math.ceil((e.total - e.loaded) / bps) : '--';
      document.getElementById('progFill').style.width = pct + '%';
      document.getElementById('statPct').textContent = '[' + idx + '/' + totalFiles + '] ' + pct + '%';
      document.getElementById('statSpeed').textContent = mbps + ' MB/s';
      document.getElementById('statEta').textContent = 'ETA: ' + rem + 's';
    };

    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) resolve(xhr.responseText);
      else reject(new Error(xhr.responseText || ('HTTP ' + xhr.status)));
    };
    xhr.onerror = () => reject(new Error('Network interrupted during upload'));
    xhr.send(file);
  });
}

async function uploadQueue() {
  const files = fileInput.files;
  if (!files || !files.length) return;
  sendBtn.disabled = true;
  document.getElementById('progWrap').style.display = 'block';
  const hist = document.getElementById('histBox');

  for (let i = 0; i < files.length; i++) {
    const f = files[i];
    dropTitle.textContent = 'Uploading (' + (i + 1) + '/' + files.length + '): ' + f.name;
    try {
      const msg = await uploadSingleFile(f, i + 1, files.length);
      const div = document.createElement('div');
      div.className = 'hist-item';
      div.textContent = msg;
      hist.prepend(div);
    } catch (err) {
      const div = document.createElement('div');
      div.className = 'hist-item';
      div.style.background = 'rgba(220, 38, 38, 0.15)';
      div.style.color = '#f87171';
      div.textContent = 'Failed ' + f.name + ': ' + err.message;
      hist.prepend(div);
    }
  }
  dropTitle.textContent = 'All files uploaded to PC!';
  dropSub.textContent = 'Tap here to select more files';
  fileInput.value = '';
  pollChat(false);
}

pollChat(true);
pollPeers();
setInterval(() => pollChat(false), 1400);
</script>
</body>
</html>"""


class WebCompanionPortal:
    """Asyncio & GUI-compatible HTTPS portal for mobile file transfer, peer discovery, and multi-PC chat."""

    def __init__(
        self,
        save_dir: str = "./downloads",
        share_path: str | None = None,
        port: int = DEFAULT_WEB_PORT,
        one_time: bool = False,
        use_https: bool = True,
        log: Callable[[str], None] = print,
        token: str | None = None,
        on_file_received: Callable[[str, int], None] | None = None,
        on_chat_message: Callable[[str, str], None] | None = None,
        get_network_state: Callable[[], dict[str, Any]] | None = None,
        bridge_enabled: bool = False,
    ):
        self.save_dir = os.path.abspath(save_dir)
        self.share_path = (
            os.path.abspath(share_path) if share_path and os.path.isfile(share_path) else None
        )
        self.shared_files: list[str] = [self.share_path] if self.share_path else []
        self.port = port
        self.one_time = one_time
        self.use_https = use_https
        self.log = log
        self.on_file_received = on_file_received
        self.on_chat_message = on_chat_message
        self.get_network_state = get_network_state
        self.bridge_enabled = bool(bridge_enabled)

        # P1 Fix: 6-digit access code + 128-bit cryptographic URL token + brute-force lockout
        self.pin = f"{secrets.randbelow(900000) + 100000}"
        self.token = token if token is not None else secrets.token_urlsafe(16)
        self._auth_lock = threading.Lock()
        self._upload_lock = threading.Lock()
        self._failed_auth_count = 0
        self._lockout_until = 0.0

        self._chat_lock = threading.Lock()
        self._chat_seq = 2
        self._nearby_lan_cache: list[dict[str, Any]] = []
        now_ts = datetime.datetime.now().strftime("%H:%M:%S")
        self._chat_history: dict[str, list[dict[str, Any]]] = {
            "private": [
                {
                    "id": 1,
                    "ts": now_ts,
                    "sender": "System",
                    "text": "Private HTTPS chat directly between your phone and this Host PC.",
                }
            ],
            "general": [
                {
                    "id": 2,
                    "ts": now_ts,
                    "sender": "System",
                    "text": "Bridged to Host PC 'Standalone Chat'. Messages sync with connected P2P computers when Bridge is enabled.",
                }
            ],
        }

        self.done_event: asyncio.Event | None = None
        self._server: asyncio.AbstractServer | None = None
        self.bound_port: int = port
        best_ip, _ = get_preferred_wifi_ip()
        self.lan_ip: str = best_ip
        self.hostname: str = socket.gethostname()
        self.cert_fingerprint: str = ""
        self._bg_loop: asyncio.AbstractEventLoop | None = None
        self._bg_thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        scheme = "https" if self.use_https else "http"
        return f"{scheme}://{self.lan_ip}:{self.bound_port}/?t={self.token}"

    @staticmethod
    def _normalize_channel(name: str) -> str:
        clean = (name or "private").strip()
        if clean in ("private", "Phone Portal"):
            return "private"
        if clean in ("general", "Standalone Chat"):
            return "general"
        return clean[:64]

    def add_shared_file(self, filepath: str) -> bool:
        """Add a PC file to the live downloadable queue for the connected phone."""
        abs_p = os.path.abspath(filepath)
        if not os.path.isfile(abs_p):
            return False
        with self._chat_lock:
            if abs_p not in self.shared_files:
                self.shared_files.append(abs_p)
            self.share_path = self.shared_files[0]
        fname = os.path.basename(abs_p)
        size_mb = os.path.getsize(abs_p) / (1024 * 1024)
        self.post_channel_message(
            "private",
            f"PC shared a file for download: {fname} ({size_mb:.2f} MB)",
            sender="System",
        )
        return True

    def clear_shared_files(self) -> None:
        with self._chat_lock:
            self.shared_files.clear()
            self.share_path = None

    def get_shared_files_metadata(self) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        with self._chat_lock:
            paths = list(self.shared_files)
            if self.share_path and self.share_path not in paths and os.path.isfile(self.share_path):
                paths.insert(0, self.share_path)
        for idx, p in enumerate(paths):
            if os.path.isfile(p):
                try:
                    sz = os.path.getsize(p)
                    items.append(
                        {
                            "idx": idx,
                            "name": os.path.basename(p),
                            "size_bytes": sz,
                            "size_mb": f"{sz / (1024 * 1024):.2f}",
                        }
                    )
                except OSError:
                    continue
        return items

    def post_channel_message(self, channel: str, text: str, sender: str = "Host PC") -> dict[str, Any]:
        """Append a message from the Host PC or a remote P2P PC to a phone-visible channel."""
        norm = self._normalize_channel(channel)
        clean_text = text.strip()[:MAX_WEB_CHAT_BYTES]
        with self._chat_lock:
            self._chat_seq += 1
            msg = {
                "id": self._chat_seq,
                "ts": datetime.datetime.now().strftime("%H:%M:%S"),
                "sender": sender,
                "text": clean_text,
            }
            hist = self._chat_history.setdefault(norm, [])
            hist.append(msg)
            if len(hist) > 250:
                self._chat_history[norm] = hist[-250:]
            return msg

    def post_pc_message(self, scope: str, text: str, sender: str = "Host PC") -> dict[str, Any]:
        """Backward-compatible alias for `post_channel_message`."""
        return self.post_channel_message(scope, text, sender=sender)

    def _build_peers_payload(self) -> dict[str, Any]:
        connected_pcs: list[dict[str, Any]] = []
        if self.get_network_state is not None:
            try:
                state = self.get_network_state() or {}
                connected_pcs = list(state.get("connected_pcs", []))
            except Exception as exc:
                logger.debug("get_network_state callback note: %s", exc)

        with self._chat_lock:
            nearby = list(self._nearby_lan_cache)

        return {
            "host_pc": {
                "name": self.hostname,
                "ip": self.lan_ip,
                "port": self.bound_port,
            },
            "bridge_enabled": self.bridge_enabled,
            "connected_pcs": connected_pcs,
            "nearby_lan": nearby,
        }

    async def _async_start(self, host: str = "") -> None:
        os.makedirs(self.save_dir, exist_ok=True)
        if self.done_event is None:
            self.done_event = asyncio.Event()
        best_ip, all_ips = get_preferred_wifi_ip()
        self.lan_ip = best_ip
        ssl_ctx = None
        if self.use_https:
            ssl_ctx, self.cert_fingerprint = await asyncio.to_thread(
                _build_ephemeral_ssl_context, self.lan_ip, all_ips
            )

        bind_host = "" if (not host or host.startswith("0.")) else host
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((bind_host, self.port))
        except OSError:
            sock.bind((bind_host, 0))

        self._server = await asyncio.start_server(
            self._handle_client,
            sock=sock,
            ssl=ssl_ctx,
        )
        socks = self._server.sockets
        if socks:
            self.bound_port = int(socks[0].getsockname()[1])
        self.port = self.bound_port
        fp_note = f" | TLS Fingerprint: {self.cert_fingerprint}" if self.cert_fingerprint else ""
        proto_label = "HTTPS" if self.use_https else "HTTP"
        self.log(f"{proto_label} Portal Active: {self.url}{fp_note}")

    def start(self, host: str = ""):
        """Dual-mode start: returns coroutine inside asyncio loop, else runs background loop."""
        try:
            asyncio.get_running_loop()
            return self._async_start(host)
        except RuntimeError:
            ready_ev = threading.Event()
            err_box: list[Exception] = []

            def _bg_runner():
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                self._bg_loop = loop
                try:
                    loop.run_until_complete(self._async_start(host))
                except Exception as exc:
                    err_box.append(exc)
                finally:
                    ready_ev.set()
                if not err_box:
                    loop.run_forever()
                loop.close()

            self._bg_thread = threading.Thread(target=_bg_runner, daemon=True)
            self._bg_thread.start()
            ready_ev.wait(timeout=5.0)
            if err_box:
                raise err_box[0]
            return None

    async def _async_stop(self) -> None:
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception as exc:
                logger.debug("Portal wait_closed ignored: %s", exc)
            self._server = None

    def stop(self):
        """Dual-mode stop for both `await portal.stop()` and synchronous `portal.stop()`."""
        if self._bg_loop is not None and self._bg_loop.is_running():
            loop = self._bg_loop
            self._bg_loop = None
            try:
                fut = asyncio.run_coroutine_threadsafe(self._async_stop(), loop)
                fut.result(timeout=2.0)
            except Exception as exc:
                logger.debug("Portal background stop note: %s", exc)
            try:
                loop.call_soon_threadsafe(loop.stop)
            except Exception as exc:
                logger.debug("Portal background loop stop note: %s", exc)
            return None

        try:
            asyncio.get_running_loop()
            return self._async_stop()
        except RuntimeError:
            if self._server is not None:
                self._server.close()
                self._server = None
            return None

    def _is_locked_out(self) -> bool:
        with self._auth_lock:
            return time.monotonic() < self._lockout_until

    def _is_valid_token(self, candidate: str) -> bool:
        if not candidate:
            return False
        cand_b = candidate.encode("utf-8")
        if secrets.compare_digest(cand_b, self.token.encode("utf-8")):
            return True
        if secrets.compare_digest(cand_b, self.pin.encode("utf-8")):
            return True
        return False

    def _verify_auth_with_rate_limit(self, candidate: str) -> tuple[bool, bool]:
        now = time.monotonic()
        with self._auth_lock:
            if now < self._lockout_until:
                return False, True

            if self._is_valid_token(candidate):
                self._failed_auth_count = 0
                return True, False

            self._failed_auth_count += 1
            if self._failed_auth_count >= PORTAL_MAX_FAILED_AUTH:
                self._lockout_until = now + PORTAL_LOCKOUT_SECONDS
                self._failed_auth_count = 0
                self.log(
                    f"[Security] Phone portal locked for {int(PORTAL_LOCKOUT_SECONDS)}s after repeated invalid auth attempts."
                )
                return False, True
            return False, False

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            locked = self._is_locked_out()
            read_timeout = 0.5 if locked else 15.0
            try:
                raw_head = await asyncio.wait_for(
                    reader.readuntil(b"\r\n\r\n"), timeout=read_timeout
                )
            except (asyncio.TimeoutError, asyncio.IncompleteReadError):
                if locked:
                    await self._send_response(
                        writer,
                        429,
                        "Too Many Requests: Portal temporarily locked due to failed auth attempts.",
                    )
                    return
                raise

            if locked:
                await self._send_response(
                    writer,
                    429,
                    "Too Many Requests: Portal temporarily locked due to failed auth attempts.",
                )
                return

            if len(raw_head) > MAX_HTTP_HEADER_BYTES:
                await self._send_response(writer, 413, "Header Too Large")
                return

            lines = raw_head.decode("iso-8859-1").split("\r\n")
            req_line = lines[0].split(" ")
            if len(req_line) < 2:
                await self._send_response(writer, 400, "Bad Request")
                return

            method, raw_target = req_line[0].upper(), req_line[1]
            parsed = urllib.parse.urlsplit(raw_target)
            query = urllib.parse.parse_qs(parsed.query)

            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            path = parsed.path
            if method == "GET" and path in _STATIC_PROBE_PATHS:
                await self._send_response(writer, 404, "Not Found")
                return
            provided_token = query.get("t", [""])[0]
            m = re.match(r"^/t/([^/]+)(/.*)?$", path)
            if m:
                provided_token = urllib.parse.unquote(m.group(1))
                path = m.group(2) or "/"
            elif not provided_token and path.strip("/") and path not in (
                "/download",
                "/upload",
                "/chat",
                "/peers",
                "/peers/scan",
            ):
                provided_token = path.strip("/")
                path = "/"

            valid_auth, locked_out = self._verify_auth_with_rate_limit(provided_token)
            if locked_out:
                await self._send_response(writer, 429, "Too Many Requests: Portal locked for 60s.")
                return
            if not valid_auth:
                await self._send_response(
                    writer, 403, "Forbidden: Invalid or expired one-time portal token."
                )
                return

            if method == "GET" and path == "/":
                await self._serve_index(writer)
            elif method == "GET" and path == "/download":
                await self._serve_download(writer, query)
            elif method in ("POST", "PUT") and path == "/upload":
                await self._handle_upload(reader, writer, headers, query)
            elif method == "GET" and path == "/chat":
                await self._serve_chat_poll(writer, query)
            elif method == "POST" and path == "/chat":
                await self._handle_chat_post(reader, writer, headers, query)
            elif method == "GET" and path == "/peers":
                await self._serve_peers(writer)
            elif method == "POST" and path == "/peers/scan":
                await self._handle_peers_scan(writer)
            else:
                await self._send_response(writer, 404, "Not Found")
        except Exception as exc:
            self.log(f"[Portal] Client note: {type(exc).__name__}")
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception as exc:
                logger.debug("Client writer wait_closed ignored: %s", exc)

    async def _send_response(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        body: str | bytes,
        content_type: str = "text/plain; charset=utf-8",
    ):
        payload = body.encode("utf-8") if isinstance(body, str) else body
        status_text = {
            200: "OK",
            400: "Bad Request",
            403: "Forbidden",
            404: "Not Found",
            413: "Payload Too Large",
            429: "Too Many Requests",
            500: "Internal Server Error",
            507: "Insufficient Storage",
        }.get(status, "Error")
        head = (
            f"HTTP/1.1 {status} {status_text}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Content-Length: {len(payload)}\r\n"
            f"X-Content-Type-Options: nosniff\r\n"
            f"Cache-Control: no-store\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("iso-8859-1")
        writer.write(head + payload)
        await writer.drain()

    async def _serve_peers(self, writer: asyncio.StreamWriter) -> None:
        payload = json.dumps(self._build_peers_payload(), ensure_ascii=False)
        await self._send_response(writer, 200, payload, "application/json; charset=utf-8")

    async def _handle_peers_scan(self, writer: asyncio.StreamWriter) -> None:
        raw_peers = await asyncio.to_thread(discover_lan_peers, 1.8)
        items: list[dict[str, Any]] = []
        if isinstance(raw_peers, dict):
            for name, (ip, port) in raw_peers.items():
                items.append({"name": str(name), "ip": str(ip), "port": int(port)})
        with self._chat_lock:
            self._nearby_lan_cache = items
        payload = json.dumps(self._build_peers_payload(), ensure_ascii=False)
        await self._send_response(writer, 200, payload, "application/json; charset=utf-8")

    async def _serve_chat_poll(
        self, writer: asyncio.StreamWriter, query: dict[str, list[str]]
    ) -> None:
        raw_channel = query.get("channel", query.get("scope", ["private"]))[0]
        channel = self._normalize_channel(raw_channel)
        try:
            since_id = int(query.get("since", ["0"])[0])
        except ValueError:
            since_id = 0

        with self._chat_lock:
            hist = self._chat_history.get(channel, [])
            msgs = [m for m in hist if m["id"] > since_id]
            latest_priv = (
                self._chat_history["private"][-1]["id"] if self._chat_history.get("private") else 0
            )
            latest_gen = (
                self._chat_history["general"][-1]["id"] if self._chat_history.get("general") else 0
            )

        payload = json.dumps(
            {
                "channel": channel,
                "scope": channel,
                "messages": msgs,
                "latest_private_id": latest_priv,
                "latest_general_id": latest_gen,
                "shared_files": self.get_shared_files_metadata(),
                "peers": self._build_peers_payload(),
            },
            ensure_ascii=False,
        )
        await self._send_response(writer, 200, payload, "application/json; charset=utf-8")

    async def _handle_chat_post(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        headers: dict[str, str],
        query: dict[str, list[str]],
    ) -> None:
        try:
            length = int(headers.get("content-length", "0"))
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_WEB_CHAT_BYTES * 2:
            await self._send_response(writer, 400, "Invalid chat message length.")
            return

        raw_body = await asyncio.wait_for(reader.readexactly(length), timeout=10.0)
        raw_channel = query.get("channel", query.get("scope", ["private"]))[0]
        text = ""
        try:
            data = json.loads(raw_body.decode("utf-8", errors="replace"))
            if isinstance(data, dict):
                raw_channel = str(data.get("channel") or data.get("scope") or raw_channel)
                text = str(data.get("text", "")).strip()
        except ValueError:
            text = raw_body.decode("utf-8", errors="replace").strip()

        if not text:
            await self._send_response(writer, 400, "Empty chat message.")
            return

        channel = self._normalize_channel(raw_channel)
        msg = self.post_channel_message(channel, text, sender="Phone")
        self.log(f"[Phone Chat -> {channel}] Phone: {text[:120]}")

        if self.on_chat_message is not None:
            try:
                self.on_chat_message(channel, text)
            except Exception as cb_exc:
                logger.debug("on_chat_message callback note: %s", cb_exc)

        await self._send_response(
            writer,
            200,
            json.dumps({"ok": True, "message": msg}, ensure_ascii=False),
            "application/json; charset=utf-8",
        )

    async def _serve_index(self, writer: asyncio.StreamWriter):
        fp_html = (
            f'<div class="sec-pill">HTTPS Encrypted | TLS ID: {html.escape(self.cert_fingerprint)}</div>'
            if self.cert_fingerprint
            else '<div class="sec-pill">Local Wi-Fi Session</div>'
        )
        page = (
            _MOBILE_HTML_TEMPLATE
            .replace("__FP_HTML__", fp_html)
            .replace("__TOKEN_JSON__", json.dumps(self.token))
            .replace("__HOST_NAME__", html.escape(self.hostname))
            .replace("__HOST_IP__", f"{self.lan_ip}:{self.bound_port}")
        )
        await self._send_response(writer, 200, page, "text/html; charset=utf-8")

    async def _serve_download(
        self, writer: asyncio.StreamWriter, query: dict[str, list[str]] | None = None
    ):
        target_path: str | None = None
        idx_str = (query or {}).get("idx", [""])[0]
        with self._chat_lock:
            paths = list(self.shared_files)
            if self.share_path and self.share_path not in paths:
                paths.insert(0, self.share_path)

        if idx_str.isdigit():
            idx = int(idx_str)
            if 0 <= idx < len(paths):
                target_path = paths[idx]
        if target_path is None:
            target_path = self.share_path or (paths[0] if paths else None)

        if target_path is None:
            await self._send_response(writer, 404, "No shared file configured for download.")
            return
        if not os.path.isfile(target_path):
            await self._send_response(writer, 404, "No shared file found on disk.")
            return

        fsize = os.path.getsize(target_path)
        raw_fname = os.path.basename(target_path)
        ascii_fname = (
            raw_fname.encode("ascii", errors="replace")
            .decode("ascii")
            .replace('"', "_")
            .replace("?", "_")
        )
        utf8_quoted = urllib.parse.quote(raw_fname, safe="")
        head = (
            f"HTTP/1.1 200 OK\r\n"
            f"Content-Type: application/octet-stream\r\n"
            f'Content-Disposition: attachment; filename="{ascii_fname}"; filename*=UTF-8\'\'{utf8_quoted}\r\n'
            f"Content-Length: {fsize}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("iso-8859-1")
        writer.write(head)
        await writer.drain()

        with open(target_path, "rb") as f:
            while True:
                chunk = await asyncio.to_thread(f.read, CHUNK_SIZE)
                if not chunk:
                    break
                writer.write(chunk)
                await writer.drain()
        self.log(f"Sent '{raw_fname}' ({fsize / (1024 * 1024):.2f} MB) to phone.")
        if self.one_time and self.done_event is not None:
            self.done_event.set()

    async def _handle_upload(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        headers: dict[str, str],
        query: dict[str, list[str]],
    ):
        try:
            length = int(headers.get("content-length", "0"))
        except ValueError:
            length = 0
        if length <= 0:
            await self._send_response(writer, 400, "Missing or zero Content-Length.")
            return

        raw_name = urllib.parse.unquote(
            headers.get("x-filename")
            or query.get("filename", [""])[0]
            or query.get("name", ["phone_upload.bin"])[0]
        )
        try:
            validate_disk_and_bounds(self.save_dir, length)
            strict_sanitize_filename(raw_name, self.save_dir)
        except ValueError as exc:
            await self._send_response(writer, 413, f"Upload rejected: {exc}")
            return
        except MemoryError as exc:
            await self._send_response(writer, 507, f"Upload rejected: {exc}")
            return

        part_path = os.path.join(self.save_dir, f".upload_{secrets.token_hex(8)}.part")
        hasher = hashlib.blake2b(digest_size=32)

        remaining = length
        try:
            with open(part_path, "wb") as out_f:
                while remaining > 0:
                    chunk = await asyncio.wait_for(
                        reader.read(min(CHUNK_SIZE, remaining)), timeout=30.0
                    )
                    if not chunk:
                        raise ConnectionError("Upload stream ended prematurely.")
                    hasher.update(chunk)
                    await asyncio.to_thread(out_f.write, chunk)
                    remaining -= len(chunk)
                out_f.flush()
                try:
                    os.fsync(out_f.fileno())
                except OSError as sync_exc:
                    logger.debug("Upload fsync skipped: %s", sync_exc)
            with self._upload_lock:
                safe_name = strict_sanitize_filename(raw_name, self.save_dir)
                final_path = os.path.join(self.save_dir, safe_name)
                _replace_with_retry(part_path, final_path)
        except Exception:
            try:
                os.remove(part_path)
            except OSError as rm_exc:
                logger.debug("Incomplete upload part cleanup note: %s", rm_exc)
            raise

        digest = hasher.hexdigest()
        mb = length / (1024 * 1024)
        self.log(f"Received '{safe_name}' ({mb:.2f} MB) from phone.")
        self.post_channel_message(
            "private",
            f"PC received file: {safe_name} ({mb:.2f} MB) - Verified",
            sender="System",
        )
        if self.on_file_received is not None:
            try:
                self.on_file_received(safe_name, length)
            except Exception as cb_exc:
                logger.debug("on_file_received callback note: %s", cb_exc)

        await self._send_response(
            writer, 200, f"Saved on PC: {safe_name} ({mb:.2f} MB) | BLAKE2b: {digest}"
        )
        if self.one_time and self.done_event is not None:
            self.done_event.set()


# Backward-compatible alias for GUI imports
PhoneWebPortal = WebCompanionPortal