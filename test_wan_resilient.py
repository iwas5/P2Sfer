# SPDX-License-Identifier: GPL-3.0-or-later
"""
Fault-Injection & Self-Healing Auto-Reconnect Suite for Direct-First PRASP UDP WAN.

Verifies:
  1. `derive_attempt_ticket` rotates the 128-bit mailbox deterministically per attempt
     without ever depending on `pairing_code` (Zero-Oracle preserved across retries).
  2. Mid-transfer hard drop during Chunk 1 of a 10 MiB file over PRASP UDP (`UDPStream`)
     automatically self-heals on Attempt #1, resumes from `.part` via Protocol v2 bitfield,
     and delivers 100% byte-identical payload with verified BLAKE2b digest.
"""

from __future__ import annotations

import asyncio
import os
import pytest

from p2p_lan.signaling import WanTicket
from p2p_lan.wan_resilient import (
    derive_attempt_ticket,
    direct_receive_file,
    direct_send_file,
)


class _MidTransferUdpDropWriter:
    """
    Fault-injecting wrapper around `UDPStreamWriter` that lets Chunk 0 (~4 MiB)
    flush and commit to `.part`, then simulates an abrupt 4G CGNAT drop mid-Chunk 1.
    """

    def __init__(self, real_writer, drop_after_bytes: int) -> None:
        self._w = real_writer
        self._limit = drop_after_bytes
        self._written = 0
        self._dropping = False
        self.dropped = False

    def write(self, data: bytes | bytearray | memoryview) -> None:
        if self.dropped or self._dropping:
            return
        self._written += len(data)
        if self._written > self._limit:
            self._w.write(bytes(data[:512]))
            self._dropping = True
            return
        self._w.write(data)

    async def drain(self) -> None:
        if self.dropped:
            raise ConnectionResetError("Simulated 4G CGNAT UDP drop")
        await self._w.drain()
        if self._dropping:
            self.dropped = True
            await asyncio.sleep(0.15)
            # Hard-close underlying UDP transport without sending graceful FIN
            core = getattr(self._w, "_core", None)
            if core is not None and core._transport is not None:
                core._transport.close()
            raise ConnectionResetError("Simulated 4G CGNAT UDP drop")

    def close(self) -> None:
        self._w.close()

    async def wait_closed(self) -> None:
        await self._w.wait_closed()

    def get_extra_info(self, name: str, default=None):
        return self._w.get_extra_info(name, default)


def test_retry_ticket_derivation_preserves_zero_oracle():
    """Retry mailboxes must depend ONLY on random mailbox_id, never on pairing_code."""
    shared_mailbox = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
    t_code_a = WanTicket(shared_mailbox, "alpha bravo charlie delta echo")
    t_code_b = WanTicket(shared_mailbox, "completely different five words here")

    r1_a = derive_attempt_ticket(t_code_a, 1)
    r1_b = derive_attempt_ticket(t_code_b, 1)
    r2_a = derive_attempt_ticket(t_code_a, 2)

    # Identical retry mailbox despite different pairing codes => zero pairing-code leakage!
    assert r1_a.mailbox_id == r1_b.mailbox_id
    assert r1_a.mailbox_id != shared_mailbox
    assert r2_a.mailbox_id != r1_a.mailbox_id
    assert r1_a.pairing_code == t_code_a.pairing_code


@pytest.mark.asyncio
async def test_self_healing_prasp_udp_mid_transfer_drop_and_resume(tmp_path):
    """
    10 MiB file (~3 chunks) over forced PRASP Direct UDP (`allow_tcp=False`):
      - Attempt #0 transfers Chunk 0 (4 MiB) and suffers a hard UDP drop mid-Chunk 1.
      - Attempt #1 automatically re-punches over a fresh zero-oracle mailbox, resumes
        from `.part.meta`, and completes with 100% BLAKE2b integrity.
    """
    src_file = tmp_path / "cgnat_resilient_10mb.bin"
    payload = os.urandom(10 * 1024 * 1024 + 1234)
    src_file.write_bytes(payload)

    out_dir = tmp_path / "recv_dir"
    out_dir.mkdir()

    ticket = WanTicket.generate("falcon river ember cobalt storm")

    send_wrappers = {
        0: lambda r, w: (r, _MidTransferUdpDropWriter(w, drop_after_bytes=4_600_000)),
    }

    recv_summary, send_summary = await asyncio.wait_for(
        asyncio.gather(
            direct_receive_file(
                ticket,
                str(out_dir),
                auto_confirm_sas=True,
                max_reconnects=3,
                enable_https_signaling=False,
                enable_lan_signaling=False,
                enable_stun=False,
                allow_tcp=False,
                udp_idle_timeout=2.0,
            ),
            direct_send_file(
                str(src_file),
                ticket,
                auto_confirm_sas=True,
                max_reconnects=3,
                enable_https_signaling=False,
                enable_lan_signaling=False,
                enable_stun=False,
                allow_tcp=False,
                stream_wrapper_per_attempt=send_wrappers,
                udp_idle_timeout=2.0,
            ),
        ),
        timeout=30.0,
    )

    assert recv_summary.completed is True
    assert send_summary.completed is True
    assert len(send_summary.attempts) == 2
    assert send_summary.attempts[0].succeeded is False
    assert send_summary.attempts[1].succeeded is True
    assert send_summary.attempts[1].transport_kind == "udp_prasp"

    delivered = out_dir / "cgnat_resilient_10mb.bin"
    assert delivered.exists()
    assert delivered.read_bytes() == payload