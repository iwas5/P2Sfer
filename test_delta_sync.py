"""Step 5A: opt-in 1-to-1 delta sync (loopback end-to-end + unit tests).

Self-contained: plain sync tests that drive asyncio.run(), isolated TOFU identity under tmp_path.
"""

import os
import json
import base64
import asyncio

import pytest

from p2p_lan import protocol
from p2p_lan.security import TOFUManager, generate_pairing_code
from p2p_lan.chunker import compute_chunk_digest
from p2p_lan.config import (
    CHUNK_SIZE,
    CHUNK_SEQ_OFFSET,
    MANIFEST_SEQ_OFFSET,
    MAX_MANIFEST_FILES,
    MAX_MANIFEST_BATCH_BYTES,
)

NAME = "data.bin"


@pytest.fixture(autouse=True)
def _isolated_identity(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.delenv("P2P_LAN_KEY_PASSPHRASE", raising=False)
    monkeypatch.setattr(TOFUManager, "_cached_private_key", None)


def _spy_sent_chunks(monkeypatch) -> list[int]:
    """Record the logical chunk ids actually encrypted (i.e. sent over the wire) by the sender."""
    sent: list[int] = []
    orig = protocol.ChunkCryptoProcessor.encrypt_chunk

    def spy(self, chunk_seq_id, raw_data, compress=True):
        sent.append(chunk_seq_id - CHUNK_SEQ_OFFSET)
        return orig(self, chunk_seq_id, raw_data, compress)

    monkeypatch.setattr(protocol.ChunkCryptoProcessor, "encrypt_chunk", spy)
    return sent


def _transfer(src, save_dir, *, tx_delta: bool, rx_delta: bool):
    """Run one sender -> receiver loopback transfer. Returns the sender's exception, or None."""
    code = generate_pairing_code()

    async def _run():
        handlers: list[asyncio.Task] = []

        async def _cb(reader, writer):
            handlers.append(asyncio.current_task())
            await protocol.handle_receiver_session(
                reader,
                writer,
                pairing_code=code,
                save_dir=str(save_dir),
                auto_confirm_sas=True,
                one_time_code=False,
                delta=rx_delta,
            )

        server = await asyncio.start_server(_cb, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        err = None
        try:
            await asyncio.wait_for(
                protocol.send_file_session(
                    "127.0.0.1",
                    port,
                    str(src),
                    code,
                    auto_confirm_sas=True,
                    delta=tx_delta,
                ),
                timeout=120,
            )
        except Exception as exc:  # returned so tests can assert on failure paths
            err = exc
        finally:
            if handlers:
                await asyncio.wait(handlers, timeout=30)
            server.close()
            await server.wait_closed()
        return err

    return asyncio.run(_run())


def _make_old_and_new(tmp_path, *, changed_chunks=(1,), extra: bytes = b""):
    """Old file = 3 full chunks + 1000 B tail (4 chunks). New = old with whole chunks replaced."""
    old = bytearray(os.urandom(3 * CHUNK_SIZE + 1000))
    new = bytearray(old)
    for cid in changed_chunks:
        start = cid * CHUNK_SIZE
        end = min(len(new), start + CHUNK_SIZE)
        new[start:end] = os.urandom(end - start)
    new += extra
    save_dir = tmp_path / "recv"
    save_dir.mkdir()
    (save_dir / NAME).write_bytes(bytes(old))
    src_dir = tmp_path / "send"
    src_dir.mkdir()
    src = src_dir / NAME
    src.write_bytes(bytes(new))
    return bytes(old), bytes(new), src, save_dir


def _leftovers(save_dir) -> list[str]:
    return sorted(p for p in os.listdir(save_dir) if p != NAME)


def test_delta_sends_only_changed_chunks(tmp_path, monkeypatch):
    old, new, src, save_dir = _make_old_and_new(tmp_path, changed_chunks=(1,))
    sent = _spy_sent_chunks(monkeypatch)

    err = _transfer(src, save_dir, tx_delta=True, rx_delta=True)

    assert err is None, repr(err)
    assert (save_dir / NAME).read_bytes() == new
    assert sorted(sent) == [1]
    assert _leftovers(save_dir) == []  # no data_1.bin, no .part/.meta/.digests litter


def test_delta_identical_file_sends_zero_chunks(tmp_path, monkeypatch):
    old, new, src, save_dir = _make_old_and_new(tmp_path, changed_chunks=())
    sent = _spy_sent_chunks(monkeypatch)

    err = _transfer(src, save_dir, tx_delta=True, rx_delta=True)

    assert err is None, repr(err)
    assert (save_dir / NAME).read_bytes() == new == old
    assert sent == []
    assert _leftovers(save_dir) == []


def test_delta_append_resends_only_changed_tail(tmp_path, monkeypatch):
    # Old tail (1000 B) becomes a full chunk 3 with different length, plus a brand-new chunk 4.
    extra = os.urandom(CHUNK_SIZE)
    old, new, src, save_dir = _make_old_and_new(tmp_path, changed_chunks=(), extra=extra)
    sent = _spy_sent_chunks(monkeypatch)

    err = _transfer(src, save_dir, tx_delta=True, rx_delta=True)

    assert err is None, repr(err)
    assert (save_dir / NAME).read_bytes() == new
    assert sorted(sent) == [3, 4]


def test_delta_shrunk_file_with_new_tail(tmp_path, monkeypatch):
    old, new, src, save_dir = _make_old_and_new(tmp_path, changed_chunks=())
    new = new[: 2 * CHUNK_SIZE] + os.urandom(10)  # chunks 0,1 identical; short new tail differs
    src.write_bytes(new)
    sent = _spy_sent_chunks(monkeypatch)

    err = _transfer(src, save_dir, tx_delta=True, rx_delta=True)

    assert err is None, repr(err)
    assert (save_dir / NAME).read_bytes() == new
    assert sorted(sent) == [2]


def test_delta_truncation_to_prefix_sends_nothing(tmp_path, monkeypatch):
    # Digests cover exactly the chunk's bytes, so a tail that is a prefix of the old chunk matches.
    old, new, src, save_dir = _make_old_and_new(tmp_path, changed_chunks=())
    new = new[: 2 * CHUNK_SIZE + 10]
    src.write_bytes(new)
    sent = _spy_sent_chunks(monkeypatch)

    err = _transfer(src, save_dir, tx_delta=True, rx_delta=True)

    assert err is None, repr(err)
    assert (save_dir / NAME).read_bytes() == new
    assert sent == []


def test_receiver_must_opt_in(tmp_path, monkeypatch):
    old, new, src, save_dir = _make_old_and_new(tmp_path, changed_chunks=(1,))
    sent = _spy_sent_chunks(monkeypatch)

    err = _transfer(src, save_dir, tx_delta=True, rx_delta=False)

    assert err is None, repr(err)
    assert (save_dir / NAME).read_bytes() == old  # untouched
    assert (save_dir / "data_1.bin").read_bytes() == new  # legacy never-overwrite behaviour
    assert sorted(sent) == [0, 1, 2, 3]


def test_sender_must_opt_in(tmp_path, monkeypatch):
    old, new, src, save_dir = _make_old_and_new(tmp_path, changed_chunks=(1,))
    sent = _spy_sent_chunks(monkeypatch)

    err = _transfer(src, save_dir, tx_delta=False, rx_delta=True)

    assert err is None, repr(err)
    assert (save_dir / NAME).read_bytes() == old
    assert (save_dir / "data_1.bin").read_bytes() == new
    assert sorted(sent) == [0, 1, 2, 3]


def test_delta_without_existing_file_behaves_normally(tmp_path, monkeypatch):
    old, new, src, save_dir = _make_old_and_new(tmp_path, changed_chunks=(1,))
    (save_dir / NAME).unlink()
    sent = _spy_sent_chunks(monkeypatch)

    err = _transfer(src, save_dir, tx_delta=True, rx_delta=True)

    assert err is None, repr(err)
    assert (save_dir / NAME).read_bytes() == new
    assert sorted(sent) == [0, 1, 2, 3]


def test_interrupted_delta_keeps_original_then_resumes(tmp_path, monkeypatch):
    old, new, src, save_dir = _make_old_and_new(tmp_path, changed_chunks=(1, 2))
    orig = protocol.ChunkCryptoProcessor.encrypt_chunk
    sent: list[int] = []
    state = {"fail": True}

    def flaky(self, chunk_seq_id, raw_data, compress=True):
        cid = chunk_seq_id - CHUNK_SEQ_OFFSET
        if state["fail"] and cid == 2:
            raise OSError("simulated sender failure")
        sent.append(cid)
        return orig(self, chunk_seq_id, raw_data, compress)

    monkeypatch.setattr(protocol.ChunkCryptoProcessor, "encrypt_chunk", flaky)

    err = _transfer(src, save_dir, tx_delta=True, rx_delta=True)

    assert err is not None
    assert (save_dir / NAME).read_bytes() == old  # original never modified before verification
    assert (save_dir / (NAME + ".part")).exists()  # seeded state kept for resume

    state["fail"] = False
    sent.clear()
    err = _transfer(src, save_dir, tx_delta=True, rx_delta=True)

    assert err is None, repr(err)
    assert (save_dir / NAME).read_bytes() == new
    assert set(sent) <= {1, 2}  # seeded chunks 0 and 3 are not re-sent
    assert _leftovers(save_dir) == []


def test_receiver_rejects_unsolicited_delta_frames(tmp_path, monkeypatch):
    old, new, src, save_dir = _make_old_and_new(tmp_path, changed_chunks=(1,))
    orig_recv = protocol._recv_encrypted_control

    async def spoof(*args, **kwargs):
        res = await orig_recv(*args, **kwargs)
        if res.get("verify") == "RECEIVER_OK":
            res["delta"] = True  # lie to the sender: pretend the receiver advertised delta
        return res

    monkeypatch.setattr(protocol, "_recv_encrypted_control", spoof)

    err = _transfer(src, save_dir, tx_delta=True, rx_delta=False)

    assert err is not None
    assert (save_dir / NAME).read_bytes() == old
    assert _leftovers(save_dir) == []


def test_hash_file_chunks_matches_pipeline_digest(tmp_path):
    data = os.urandom(2 * CHUNK_SIZE + 123)
    path = tmp_path / "f.bin"
    path.write_bytes(data)

    digests = protocol._hash_file_chunks(str(path), 3)

    assert digests == [
        compute_chunk_digest(i, data[i * CHUNK_SIZE : (i + 1) * CHUNK_SIZE]) for i in range(3)
    ]


def test_replace_with_retry_retries_permission_error(tmp_path, monkeypatch):
    calls = {"n": 0}
    real_replace = os.replace

    def flaky_replace(src, dst):
        calls["n"] += 1
        if calls["n"] < 3:
            raise PermissionError("sharing violation")
        return real_replace(src, dst)

    monkeypatch.setattr(protocol.os, "replace", flaky_replace)
    monkeypatch.setattr(protocol.time, "sleep", lambda _s: None)
    a, b = tmp_path / "a", tmp_path / "b"
    a.write_bytes(b"new")
    b.write_bytes(b"old")

    protocol._replace_with_retry(str(a), str(b))

    assert calls["n"] == 3
    assert b.read_bytes() == b"new"


def test_replace_with_retry_gives_up_after_five_attempts(tmp_path, monkeypatch):
    def always_fail(src, dst):
        raise PermissionError("locked")

    monkeypatch.setattr(protocol.os, "replace", always_fail)
    monkeypatch.setattr(protocol.time, "sleep", lambda _s: None)
    raised = False
    try:
        protocol._replace_with_retry("x", "y")
    except PermissionError:
        raised = True
    assert raised


def test_delta_wire_constants_are_safe():
    # Nonce = salt + seq (packet type is only in the AAD), so the ranges must never overlap.
    assert protocol.DELTA_SEQ_OFFSET > MANIFEST_SEQ_OFFSET + MAX_MANIFEST_FILES
    # A full batch must fit the manifest-sized frame budget once base64 + JSON wrapped.
    raw = b"\x00" * (protocol.DELTA_DIGESTS_PER_BATCH * 32)
    frame = json.dumps({"d": base64.b64encode(raw).decode("ascii")}).encode("utf-8")
    assert len(frame) <= MAX_MANIFEST_BATCH_BYTES
    # 120 GiB at 4 MiB chunks stays far below the nonce gap to the next range.
    max_batches = (30_720 + protocol.DELTA_DIGESTS_PER_BATCH - 1) // protocol.DELTA_DIGESTS_PER_BATCH
    assert max_batches < 1000