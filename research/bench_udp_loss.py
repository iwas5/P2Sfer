#!/usr/bin/env python3
"""
Research Track 3 Benchmark: UDPStream Goodput & Retransmission Under WAN Loss.

Simulates realistic WAN conditions (RTT, jitter, uniform loss, and 4G/5G burst loss)
using a deterministic in-process UDP impairment proxy and verifies 100% BLAKE2b integrity.

Usage:
    $env:PYTHONPATH="$PWD\\src"
    python research\\bench_udp_loss.py --size-mb 16 --out research\\udp_loss_results.json
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import os
import random
import socket
import sys
import time
from collections import deque
from dataclasses import asdict, dataclass
from pathlib import Path

from P2Sfer.udp_stream import create_udp_stream, derive_stream_token

logger = logging.getLogger("bench_udp_loss")


@dataclass
class WanProfile:
    name: str
    one_way_ms: float
    jitter_ms: float
    loss_rate: float
    burst_prob: float  # Probability of staying in loss burst (Gilbert-Elliott)


@dataclass
class BenchResult:
    profile: str
    size_mb: float
    elapsed_s: float
    goodput_mb_s: float
    packets_sent: int
    retransmits: int
    rtx_ratio: float
    srtt_ms: float
    integrity_ok: bool


DEFAULT_PROFILES: list[WanProfile] = [
    WanProfile("Loopback Clean (0% loss, no injected delay)", 1.0, 0.2, 0.0, 0.0),
    WanProfile("Regional Fiber (0.2% loss, 24ms RTT)", 12.0, 2.0, 0.002, 0.1),
    WanProfile("Mobile 4G CGNAT (1.0% loss, 56ms RTT)", 28.0, 8.0, 0.010, 0.25),
    WanProfile("Congested 4G Burst (2.5% loss, 80ms RTT)", 40.0, 12.0, 0.025, 0.45),
]


class _ImpairedUdpProxy(asyncio.DatagramProtocol):
    """Bidirectional FIFO UDP proxy injecting controlled latency, jitter, and burst loss."""

    def __init__(
        self,
        peer_a: tuple[str, int],
        peer_b: tuple[str, int],
        profile: WanProfile,
        seed: int = 42,
    ) -> None:
        self.peer_a = peer_a
        self.peer_b = peer_b
        self.profile = profile
        # Non-cryptographic PRNG seeded for repeatable packet-loss benchmark runs.
        self.rng = random.Random(seed)  # nosec B311
        self.in_burst = False
        self.transport: asyncio.DatagramTransport | None = None
        self.loop = asyncio.get_running_loop()
        self._last_deliver: dict[tuple[str, int], float] = {}
        self._queues: dict[tuple[str, int], deque[bytes]] = {
            peer_a: deque(),
            peer_b: deque(),
        }

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def _should_drop(self) -> bool:
        if self.profile.loss_rate <= 0.0:
            return False
        if self.in_burst:
            if self.rng.random() < self.profile.burst_prob:
                return True
            self.in_burst = False
        if self.rng.random() < self.profile.loss_rate:
            self.in_burst = True
            return True
        return False

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if self.transport is None:
            return
        dst = self.peer_b if addr == self.peer_a else self.peer_a
        if self._should_drop():
            return
        if self.profile.one_way_ms <= 1.0 and self.profile.jitter_ms <= 0.5:
            self.transport.sendto(data, dst)
            return

        now = self.loop.time()
        delay_s = max(
            0.0,
            (
                self.profile.one_way_ms
                + self.rng.uniform(-self.profile.jitter_ms, self.profile.jitter_ms)
            )
            / 1000.0,
        )
        # Preserve realistic FIFO router queueing (jitter adds spacing, not mass scrambling).
        deliver_at = max(now + delay_s, self._last_deliver.get(dst, 0.0))
        self._last_deliver[dst] = deliver_at

        self._queues[dst].append(data)
        wait_s = deliver_at - now
        if wait_s <= 0.0005:
            self._flush_one(dst)
        else:
            self.loop.call_later(wait_s, self._flush_one, dst)

    def _flush_one(self, dst: tuple[str, int]) -> None:
        q = self._queues.get(dst)
        if not q or self.transport is None or self.transport.is_closing():
            return
        pkt = q.popleft()
        try:
            self.transport.sendto(pkt, dst)
        except OSError as exc:
            logger.debug("Proxy delayed send skipped: %s", exc)


async def run_profile_benchmark(profile: WanProfile, size_mb: float) -> BenchResult:
    total_bytes = int(size_mb * 1024 * 1024)
    chunk_size = 256 * 1024
    token = derive_stream_token(b"bench-udp-loss-key")

    sock_a = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock_a.bind(("127.0.0.1", 0))
    addr_a = sock_a.getsockname()

    sock_b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock_b.bind(("127.0.0.1", 0))
    addr_b = sock_b.getsockname()

    sock_proxy = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for opt in (socket.SO_SNDBUF, socket.SO_RCVBUF):
        try:
            sock_proxy.setsockopt(socket.SOL_SOCKET, opt, 4 * 1024 * 1024)
        except OSError:
            pass
    sock_proxy.bind(("127.0.0.1", 0))
    addr_proxy = sock_proxy.getsockname()

    loop = asyncio.get_running_loop()
    proxy_transport, _ = await loop.create_datagram_endpoint(
        lambda: _ImpairedUdpProxy(addr_a, addr_b, profile),
        sock=sock_proxy,
    )

    r_a, w_a = await create_udp_stream(
        sock_a, addr_proxy, conn_token=token, initial_rtt_ms=max(4.0, profile.one_way_ms * 2.0)
    )
    r_b, w_b = await create_udp_stream(
        sock_b, addr_proxy, conn_token=token, initial_rtt_ms=max(4.0, profile.one_way_ms * 2.0)
    )

    payload_block = os.urandom(chunk_size)
    tx_hasher = hashlib.blake2b(digest_size=32)
    rx_hasher = hashlib.blake2b(digest_size=32)

    async def _sender() -> None:
        remaining = total_bytes
        while remaining > 0:
            take = min(chunk_size, remaining)
            piece = payload_block if take == chunk_size else payload_block[:take]
            tx_hasher.update(piece)
            w_a.write(piece)
            await w_a.drain()
            remaining -= take
        w_a.close()
        await w_a.wait_closed()

    async def _receiver() -> None:
        received = 0
        while received < total_bytes:
            want = min(chunk_size, total_bytes - received)
            data = await r_b.readexactly(want)
            rx_hasher.update(data)
            received += len(data)
        w_b.close()
        await w_b.wait_closed()

    t0 = time.perf_counter()
    try:
        await asyncio.gather(_sender(), _receiver())
    finally:
        proxy_transport.close()
        sock_proxy.close()

    elapsed = max(0.001, time.perf_counter() - t0)
    goodput = (total_bytes / (1024 * 1024)) / elapsed
    st = w_a.stats
    rtx_ratio = st.packets_retransmitted / max(1, st.packets_sent)
    integrity_ok = tx_hasher.hexdigest() == rx_hasher.hexdigest()

    return BenchResult(
        profile=profile.name,
        size_mb=size_mb,
        elapsed_s=round(elapsed, 3),
        goodput_mb_s=round(goodput, 2),
        packets_sent=st.packets_sent,
        retransmits=st.packets_retransmitted,
        rtx_ratio=round(rtx_ratio, 4),
        srtt_ms=st.srtt_ms,
        integrity_ok=integrity_ok,
    )


async def _main_async(size_mb: float, out_path: str) -> int:
    print(f"=== Research Track 3: UDPStream WAN Loss Benchmark ({size_mb:.1f} MiB/run) ===\n")
    print(f"{'WAN Profile':<42} | {'Goodput':>10} | {'RTX %':>7} | {'SRTT':>8} | {'Hash'}")
    print("-" * 86)

    results: list[BenchResult] = []
    for prof in DEFAULT_PROFILES:
        res = await run_profile_benchmark(prof, size_mb)
        results.append(res)
        status = "OK" if res.integrity_ok else "FAIL"
        print(
            f"{res.profile:<42} | {res.goodput_mb_s:7.2f} MB/s | "
            f"{res.rtx_ratio * 100:6.2f}% | {res.srtt_ms:6.1f}ms | {status}"
        )

    if out_path:
        p = Path(out_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps([asdict(r) for r in results], indent=2), encoding="utf-8")
        print(f"\nSaved benchmark dataset -> {p}")

    return 0 if all(r.integrity_ok for r in results) else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="UDPStream WAN Loss Research Benchmark")
    parser.add_argument("--size-mb", type=float, default=16.0, help="Payload size per run in MiB")
    parser.add_argument("--out", type=str, default="", help="Optional JSON output path")
    args = parser.parse_args()
    return asyncio.run(_main_async(args.size_mb, args.out))


if __name__ == "__main__":
    sys.exit(main())