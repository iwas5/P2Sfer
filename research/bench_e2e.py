#!/usr/bin/env python3
"""End-to-end benchmarks for P2Sfer over loopback.

The receiver runs in its own process, so sender and receiver use separate cores,
as they would on two machines. Loopback removes the network from the picture, so
the throughput shown is the CEILING of the app's pipeline (crypto + zstd + disk +
hashing). Compare it with your link speed (--link-mbps).

Setup:  pip install cryptography zstandard spake2 tqdm psutil
Run:    python bench_e2e.py --src /path/to/project/src
"""
import argparse
import asyncio
import contextlib
import glob
import io
import json
import multiprocessing as mp
import os
import platform
import shutil
import sys
import tempfile
import threading
import time

os.environ.setdefault("TQDM_DISABLE", "1")
import psutil  # noqa: E402

MB = 1024 * 1024
CHUNK = 4 * MB
CODE = "123-oak-river"
KINDS = {  # name -> (extension, content)
    "bin_random": (".bin", "random"),   # incompressible, but app still tries zstd
    "zip_random": (".zip", "random"),   # incompressible, zstd skipped by extension
    "log_text": (".log", "text"),       # highly compressible
}


class Monitor:
    """Samples peak RSS (thread), event-loop lag (coroutine) and CPU time."""

    def start(self):
        self.proc = psutil.Process()
        self.rss0 = self.proc.memory_info().rss
        self.peak = self.rss0
        self.cpu0 = sum(self.proc.cpu_times()[:2])
        self.lags = []
        self._stop = threading.Event()
        self.t0 = time.perf_counter()

        def sample():
            while not self._stop.is_set():
                self.peak = max(self.peak, self.proc.memory_info().rss)
                time.sleep(0.05)

        threading.Thread(target=sample, daemon=True).start()

    async def lag_task(self):
        loop = asyncio.get_running_loop()
        while True:
            t = loop.time()
            await asyncio.sleep(0.01)
            self.lags.append(max(0.0, loop.time() - t - 0.01))

    def summary(self):
        self._stop.set()
        wall = max(time.perf_counter() - self.t0, 1e-9)
        return {
            "cpu_s": round(sum(self.proc.cpu_times()[:2]) - self.cpu0, 2),
            "rss_growth_MB": round((self.peak - self.rss0) / MB, 1),
            "loop_lag_max_ms": round(max(self.lags or [0]) * 1000, 1),
            "loop_blocked_pct": round(100 * sum(self.lags) / wall, 1),
        }


def _receiver_proc(q, save_dir, code, src):
    sys.path.insert(0, src)
    from P2Sfer.protocol import handle_receiver_session

    out = io.StringIO()

    async def main():
        mon = Monitor()
        mon.start()
        done = asyncio.Event()      # set by the app only after a verified transfer
        finished = asyncio.Event()  # set when the first session ends, whatever the outcome

        async def handler(r, w):
            try:
                await handle_receiver_session(r, w, code, save_dir, True, done)
            finally:
                finished.set()

        server = await asyncio.start_server(handler, "127.0.0.1", 0)
        q.put(("port", server.sockets[0].getsockname()[1]))
        lag = asyncio.create_task(mon.lag_task())
        try:
            await asyncio.wait_for(finished.wait(), timeout=7200)
        except asyncio.TimeoutError:
            pass
        lag.cancel()
        server.close()
        return mon.summary()

    with contextlib.redirect_stdout(out):
        stats = asyncio.run(main())
    q.put(("done", {**stats, "ok": "erified and saved" in out.getvalue(),
                    "log": out.getvalue().strip()[-300:]}))


def run_transfer(src_file, save_dir, srcdir, code=CODE, drop_after=None):
    """Run one sender->receiver session. Returns metrics dict."""
    from P2Sfer import chunker
    from P2Sfer.protocol import send_file_session

    ctx = mp.get_context("spawn")
    q = ctx.Queue()
    p = ctx.Process(target=_receiver_proc, args=(q, save_dir, CODE, srcdir))
    p.start()
    _, port = q.get(timeout=120)

    # Count (and optionally cut off) chunk sends by wrapping encrypt_chunk.
    orig = chunker.ChunkCryptoProcessor.encrypt_chunk
    state = {"n": 0}

    def wrapped(self, chunk_id, raw, compress):
        if drop_after is not None and state["n"] >= drop_after:
            raise ConnectionResetError("simulated connection drop")
        state["n"] += 1
        return orig(self, chunk_id, raw, compress)

    chunker.ChunkCryptoProcessor.encrypt_chunk = wrapped
    mon, out, err = Monitor(), io.StringIO(), None

    async def go():
        lag = asyncio.create_task(mon.lag_task())
        try:
            await send_file_session("127.0.0.1", port, src_file, code, True)
        finally:
            lag.cancel()

    mon.start()
    t0 = time.perf_counter()
    try:
        with contextlib.redirect_stdout(out):
            asyncio.run(go())
    except BaseException as exc:  # noqa: BLE001 - benchmark must record any failure
        err = type(exc).__name__
    wall = time.perf_counter() - t0
    tx = mon.summary()
    chunker.ChunkCryptoProcessor.encrypt_chunk = orig
    _, rx = q.get(timeout=7200)
    p.join(30)
    return {"wall_s": round(wall, 3), "ok": err is None and rx["ok"], "error": err,
            "chunks_sent": state["n"], "tx": tx, "rx": rx}


def make_file(path, size, content):
    if content == "random":
        block = os.urandom(CHUNK)
    else:
        lines = (b"%08d INFO GET /api/v1/items/%d 200 %dms\n" % (i, i * 7 % 9973, i % 97)
                 for i in range(CHUNK // 40))
        block = b"".join(lines)[:CHUNK]
    with open(path, "wb") as f:
        left = size
        while left > 0:
            n = min(left, len(block))
            f.write(block[:n])
            left -= n


def fresh_dir(root, name):
    d = os.path.join(root, name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    return d


def bench_throughput(args, root, res):
    from P2Sfer.chunker import compute_file_blake2b

    link = args.link_mbps / 8
    for size_mb in args.sizes:
        size = size_mb * MB
        if shutil.disk_usage(root).free < 2 * size + 1024 * MB:
            print(f"skip {size_mb} MB: not enough free disk in {root}")
            continue
        for kind in args.kinds:
            ext, content = KINDS[kind]
            src = os.path.join(root, f"src_{kind}_{size_mb}{ext}")
            make_file(src, size, content)
            t = time.perf_counter()
            compute_file_blake2b(src)
            hash_s = time.perf_counter() - t
            for rep in range(args.reps):
                r = run_transfer(src, fresh_dir(root, "rx"), args.src)
                mbps = size / MB / r["wall_s"]
                row = {"kind": kind, "size_MB": size_mb, "rep": rep, "MBps": round(mbps, 1),
                       "pct_of_link": round(100 * mbps / link, 1),
                       "hash_pass_s_each_side": round(hash_s, 2), **r}
                res["throughput"].append(row)
                print(f"{kind:11} {size_mb:6} MB  {mbps:7.1f} MB/s  {row['pct_of_link']:6.1f}% of link  "
                      f"tx cpu {r['tx']['cpu_s']}s rx cpu {r['rx']['cpu_s']}s  "
                      f"loop blocked tx/rx {r['tx']['loop_blocked_pct']}/{r['rx']['loop_blocked_pct']}%  "
                      f"ok={r['ok']}")
            os.remove(src)


def bench_latency(args, root, res):
    tiny = os.path.join(root, "tiny.bin")
    with open(tiny, "wb") as f:
        f.write(os.urandom(1024))
    good, bad = [], []
    for _ in range(args.latency_reps):
        good.append(run_transfer(tiny, fresh_dir(root, "rx"), args.src)["wall_s"])
        r = run_transfer(tiny, fresh_dir(root, "rx"), args.src, code="wrong-code-999")
        bad.append(r["wall_s"])
    good.sort()
    bad.sort()
    res["latency"] = {"small_file_s_p50": good[len(good) // 2], "small_file_s_max": good[-1],
                      "wrong_code_reject_s_p50": bad[len(bad) // 2], "wrong_code_reject_s_max": bad[-1]}
    print("latency:", res["latency"])


def bench_resume(args, root, res):
    import base64
    size = args.resume_mb * MB
    total = (size + CHUNK - 1) // CHUNK
    src = os.path.join(root, "resume_src.zip")
    make_file(src, size, "random")
    for frac in (0.1, 0.5, 0.9):
        k = max(1, int(total * frac))
        rx = fresh_dir(root, "rx")
        r1 = run_transfer(src, rx, args.src, drop_after=k)
        metas = glob.glob(os.path.join(rx, "*.part.meta")) + glob.glob(os.path.join(rx, ".*.part.meta"))
        persisted = 0
        if metas:
            with open(metas[0], "r", encoding="utf-8") as mf:
                mdata = json.load(mf)
            if "bitfield" in mdata:
                persisted = int.from_bytes(base64.b64decode(mdata["bitfield"]), "big").bit_count()
            else:
                persisted = len(mdata.get("received", []))
        r2 = run_transfer(src, rx, args.src)
        row = {"drop_at_pct": int(frac * 100), "total_chunks": total, "sent_before_drop": r1["chunks_sent"],
               "chunks_persisted": persisted, "chunks_sent_on_resume": r2["chunks_sent"],
               "chunks_resent": r1["chunks_sent"] + r2["chunks_sent"] - total,
               "resume_wall_s": r2["wall_s"], "ok": r2["ok"]}
        res["resume"].append(row)
        print("resume:", row)
    os.remove(src)


def hw_info(args):
    cpu = platform.processor() or platform.machine()
    try:
        with open("/proc/cpuinfo") as f:
            cpu = next(l.split(":", 1)[1].strip() for l in f if l.startswith("model name"))
    except (OSError, StopIteration):
        pass
    return {"cpu": cpu, "logical_cores": psutil.cpu_count(), "ram_GB": round(psutil.virtual_memory().total / 1e9, 1),
            "os": platform.platform(), "python": platform.python_version(), "link_mbps_assumed": args.link_mbps}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    default_src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
    ap.add_argument("--src", default=default_src, help="folder containing the P2Sfer package")
    ap.add_argument("--sizes", default="512,2048", help="comma-separated file sizes in MB")
    ap.add_argument("--kinds", default=",".join(KINDS))
    ap.add_argument("--reps", type=int, default=1)
    ap.add_argument("--resume-mb", type=int, default=512)
    ap.add_argument("--latency-reps", type=int, default=10)
    ap.add_argument("--link-mbps", type=float, default=1000, help="link speed in Mbit/s (1000 = gigabit)")
    ap.add_argument("--workdir", default=None, help="folder on the SSD to test (default: system temp)")
    ap.add_argument("--out", default="bench_e2e_results.json")
    args = ap.parse_args()
    args.sizes = [int(s) for s in args.sizes.split(",") if s]
    args.kinds = [k for k in args.kinds.split(",") if k]
    args.src = os.path.abspath(args.src)
    sys.path.insert(0, args.src)
    try:
        import P2Sfer.protocol  # noqa: F401
    except ImportError as exc:
        sys.exit(f"Import failed: {exc}\nRun: pip install cryptography zstandard spake2 tqdm zeroconf psutil")

    if args.workdir:
        os.makedirs(args.workdir, exist_ok=True)
    root = tempfile.mkdtemp(prefix="p2pbench_", dir=args.workdir)
    res = {"system": hw_info(args), "throughput": [], "latency": {}, "resume": []}
    try:
        bench_throughput(args, root, res)
        bench_latency(args, root, res)
        if args.resume_mb > 0:
            bench_resume(args, root, res)
    finally:
        shutil.rmtree(root, ignore_errors=True)
        with open(args.out, "w") as f:
            json.dump(res, f, indent=2)
        print(f"\nResults written to {args.out}")


if __name__ == "__main__":
    main()
