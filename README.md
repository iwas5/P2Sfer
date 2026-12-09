<p align="center"><img src="assets/p2sfer_logo.png" width="128"></p>

# P2Sfer — Zero-Trust P2P Transfer

**Private, zero-relay-by-default peer-to-peer file sharing, folder sync, and encrypted chat — built for massive transfers (up to 120 GB) across local LANs and real-world WAN NAT/CGNATs.**

Licensed under **GNU GPLv3 (`GPL-3.0-or-later`)** — free, open-source, auditable, with zero accounts, zero telemetry, and zero cloud storage.

I started this project because I wanted an easy, private way to share large files with my friend over a local area network (LAN) or wide area network (WAN). I hope you enjoy sharing files with your family and friends—or between your own devices!

---

## Highlights

* **Direct-First, Zero-Relay Default:** Transfers connect peer-to-peer directly over LAN, Global IPv6, Direct TCP/Role-Reversal, or **PRASP (Predictive, Rate-Adaptive UDP Hole Punching)** over a custom pure-Python SACK UDP transport (`PUS3`). Zero bytes of file data touch a central server unless you explicitly opt into your own blind TLS relay (`--relay`).
* **Massive File & Folder Support:** Pipelined `Protocol v2` streams files and directories up to **120 GB** with flat **~40–68 MB RAM**, Zstd compression, optional **Delta Sync**, and resumable partial transfers (`.part` + `.part.meta`).
* **End-to-End Encrypted Chat Hub:** Includes both **In-Transfer Chat** and **Standalone Chat** over the same Direct-WAN PRASP transport, with live RTT telemetry and replay protection.
* **Local HTTPS Phone Portal:** Scan a QR code to exchange files and chat between your PC and phone over local Wi-Fi with zero third-party apps.
* **Pure-Python Networking Core:** No custom C/C++/Rust native networking extensions — avoids Windows 11 Smart App Control DLL blocking while keeping cryptography hardware-accelerated via `cryptography`.

---

## Security Model (Hostile-Network Threat Model)

Every session assumes an active Man-in-the-Middle (MitM) on the network:

| Security Layer | Mechanism |
| :--- | :--- |
| **Key Exchange** | Symmetric **SPAKE2** PAKE from a one-time 5-word pairing code |
| **Key Derivation** | **HKDF-SHA256** deriving directional encryption keys, 4-byte nonce salts, and a 6-digit **SAS** |
| **Transport Encryption** | **AES-256-GCM** with deterministic 12-byte nonces and strict AAD binding (`session_id`, frame type, `chunk_id`, compression flag) |
| **Device Identity** | **Ed25519 TOFU** (Trust-On-First-Use) bound to the handshake transcript; private key protected at rest (Windows DPAPI / `0600`) |
| **WAN Signaling** | **Zero-Oracle Tickets** (`<128-bit random mailbox>:<5-word SPAKE2 code>`) — passive observers learn 0 bits about the pairing code |
| **Data Integrity** | Streaming **BLAKE2b** verification, atomic `.part` promotion, and strict path/zip-bomb/disk-space guards |

---

## 5-Tier Direct-First Connection Ladder

```text
Peer A & Peer B share a 1-to-1 Ticket (<random-mailbox>:<5-word-code>)
   │
   ├─ Tier 0: Local LAN IPv4 (TCP)                   -> Full LAN / Wi-Fi speed (275–450+ MB/s)
   ├─ Tier 1: Global IPv6 Direct (TCP)               -> Bypasses IPv4 CGNAT directly
   ├─ Tier 2: Direct / Role-Reversal (TCP + HMAC)    -> Full ISP speed when one peer accepts TCP
   ├─ Tier 3: PRASP Direct UDP Punch + PUS3 Stream   -> Punches Home Cone NAT & 1-sided 4G/5G CGNAT
   └─ Tier 4: Opt-In Blind TLS Relay (--relay)       -> OFF by default; self-hostable fallback
```

---

## Empirical Performance (`PUS3` Westwood+ / 256-bit SACK + Token-Bucket Pacing)

Measured on Windows 11 (Python 3.15, 16 MiB payload, 100% BLAKE2b integrity verified across all profiles via `research/bench_udp_loss.py`):

| Simulated WAN Profile | Reno AIMD (Baseline) | CUBIC-Lite | Westwood+ (64-bit SACK) | **`PUS3` (256-bit SACK + Pacing)** | Speedup vs Reno | Measured RTX |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Loopback Clean (0% loss)** | 26.02 MB/s | 25.62 MB/s | 25.71 MB/s | **26.41 MB/s** | 1.0× | **0.00%** |
| **Regional Fiber (0.2% loss, 24 ms RTT)** | 1.72 MB/s | 4.87 MB/s | 7.20 MB/s | **8.63 MB/s** (~69 Mbps) | **5.0×** | **0.28%** |
| **Mobile 4G CGNAT (1.0% loss, 56 ms RTT)** | 0.37 MB/s | 0.64 MB/s | 1.50 MB/s | **3.18 MB/s** (~25.4 Mbps) | **8.6×** | **1.43%** |
| **Congested 4G Burst (2.5% loss, 80 ms RTT)** | 0.24 MB/s | 0.30 MB/s | 0.55 MB/s | **1.32 MB/s** (~10.6 Mbps) | **5.5×** | **4.48%** |

* **Live WAN Verification:** Verified end-to-end zero-relay transfers across real consumer ISP NAT (`EIM_CONE_PORT_PRESERVING`) and a 4G/5G mobile hotspot at **34 ms RTT**.
* **LAN Throughput:** **275–450+ MB/s** over kernel TCP with ~40–68 MB flat RAM usage.

---

## Quick Start

### 1. Install From Source
```bash
git clone https://github.com/iwas5/P2Sfer.git
cd P2Sfer
pip install -e .
```
### 2. Launch the Desktop GUI
```bash
p2sfer-gui
# or: python -m P2Sfer.gui
```

### 3. Direct-WAN CLI (Zero-Relay Default)
```bash
# Receiver (prints a private Ticket):
p2sfer receive --wan --save-dir ./downloads

# Sender (paste the Ticket):
p2sfer send ./large_archive.zip --wan --ticket "<mailbox>:<5-word-code>"
```
`--wan-direct` remains available as a compatibility alias for `--wan`. Direct-WAN
receiver mode supports automatic reconnect/resume; `--keep-alive` is not supported
in this mode. `--smart` remains a separate Smart-WAN option.

### 4. Inspect Your NAT Type (Anonymized)
```bash
p2sfer nat-probe
```

---

## Running Tests & Security Audit

```bash
pytest -v
bandit -r src/ research/
```

---

## Download Executable

You can download the ready-to-run Windows package directly from the latest release:
**[Download P2Sfer (Latest Release — v3.1.1)](https://github.com/iwas5/P2Sfer/releases/latest)**

---

## License

Copyright (C) 2026 iwas5 / P2Sfer Contributors.
This program is free software: you can redistribute it and/or modify it under the terms of the **GNU General Public License v3.0 or later**. See [LICENSE](LICENSE) for details.
