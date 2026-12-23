"""Multi-process storage conformance and transaction rollback tests (test-only)."""

from __future__ import annotations

import json
import multiprocessing as mp
from pathlib import Path

import pytest

from pipeline.jobs import rw2_claim_model as rw2
from tests.jobs import rw2_multiprocess_support as mp_support

pytestmark = pytest.mark.skipif(
    not mp_support.HAVE_FCNTL, reason="fcntl unavailable on this platform"
)
CTX = mp.get_context("spawn")


def _run(target, args, out_path=None, timeout=40):
    process = CTX.Process(target=target, args=tuple(args))
    process.start()
    process.join(timeout)
    if process.is_alive():
        process.terminate()
        process.join(5)
        raise AssertionError("child process did not finish")
    return process.exitcode


def _read(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_two_processes_create_claim_one_winner(tmp_path):
    root = tmp_path / "store"
    outs = [tmp_path / f"out{i}.json" for i in range(3)]
    procs = []
    for i, out in enumerate(outs):
        p = CTX.Process(
            target=mp_support.mp_create_worker,
            args=(str(root), "tsk_mpcreate000001", f"worker-{i}", str(out)),
        )
        p.start()
        procs.append(p)
    for p in procs:
        p.join(40)
        assert p.exitcode == 0
    results = [_read(o) for o in outs]
    assert [r["ok"] for r in results].count(True) == 1
    store = mp_support.CrossProcessJsonFileStore(root)
    record = store.load("tsk_mpcreate000001")
    assert record is not None
    rw2.validate_record(record)
    assert record.owner_id in {r["owner"] for r in results if r["ok"]}


def test_two_processes_cas_and_stale_version_rejected(tmp_path):
    root = tmp_path / "store"
    store = mp_support.CrossProcessJsonFileStore(root)
    job_id = "tsk_mpcas000000001"
    assert store.compare_and_set(job_id, None, mp_support.make_record(job_id, "p0"))[0] is True
    outs = [tmp_path / "cas0.json", tmp_path / "cas1.json"]
    procs = []
    for i, out in enumerate(outs):
        p = CTX.Process(
            target=mp_support.mp_cas_worker, args=(str(root), job_id, f"p{i}-new", 1, str(out))
        )
        p.start()
        procs.append(p)
    for p in procs:
        p.join(40)
        assert p.exitcode == 0
    results = [_read(o) for o in outs]
    assert [r["ok"] for r in results].count(True) == 1
    final = store.load(job_id)
    assert final is not None and final.version == 2 and final.fencing_token == 2
    # stale expected_version from the losing writer is rejected without overwriting
    stale = store.compare_and_set(
        job_id, 1, mp_support.make_record(job_id, "stale", version=2, token=2)
    )
    assert stale[0] is False and stale[1] == final


def test_crash_before_rename_keeps_old_record_and_retry_succeeds(tmp_path):
    root = tmp_path / "store"
    store = mp_support.CrossProcessJsonFileStore(root)
    job_id = "tsk_mpcrashb00001"
    old = mp_support.make_record(job_id, "p0")
    assert store.compare_and_set(job_id, None, old)[0] is True
    exitcode = _run(
        mp_support.mp_crash_worker,
        (str(root), job_id, "crashed", 1, "before_rename"),
    )
    assert exitcode == 17
    assert store.load(job_id) == old
    ok, current = store.compare_and_set(
        job_id, 1, mp_support.make_record(job_id, "p1", version=2, token=2)
    )
    assert ok is True and current.version == 2 and current.owner_id == "p1"
    rw2.validate_record(current)


def test_crash_after_rename_before_response_is_durable(tmp_path):
    root = tmp_path / "store"
    store = mp_support.CrossProcessJsonFileStore(root)
    job_id = "tsk_mpcrasha00001"
    assert store.compare_and_set(job_id, None, mp_support.make_record(job_id, "p0"))[0] is True
    exitcode = _run(
        mp_support.mp_crash_worker,
        (str(root), job_id, "crashed", 1, "after_rename"),
    )
    assert exitcode == 18
    durable = store.load(job_id)
    assert durable is not None and durable.version == 2 and durable.owner_id == "crashed"
    stale = store.compare_and_set(
        job_id, 1, mp_support.make_record(job_id, "stale", version=2, token=2)
    )
    assert stale[0] is False and stale[1] == durable


def test_two_processes_submit_same_job_one_executor_invocation(tmp_path):
    root = tmp_path / "store"
    outs = [tmp_path / "submit0.json", tmp_path / "submit1.json"]
    procs = []
    for i, out in enumerate(outs):
        p = CTX.Process(
            target=mp_support.mp_submit_worker,
            args=(str(root), "tsk_mpsubmit00001", f"worker-{i}", str(out)),
        )
        p.start()
        procs.append(p)
    for p in procs:
        p.join(40)
        assert p.exitcode == 0
    results = [_read(o) for o in outs]
    assert sum(r["executor_invoked"] for r in results) == 1
    # A losing submitter may observe any valid in-flight/terminal ClaimState
    # depending on scheduling; the invariants are one executor invocation and
    # a terminal record after both processes join.
    valid_states = {state.value for state in rw2.ClaimState}
    assert all(r["state"] in valid_states for r in results)
    assert all(r["state"] != rw2.ClaimState.READY.value for r in results)
    store = mp_support.CrossProcessJsonFileStore(root)
    record = store.load("tsk_mpsubmit00001")
    assert record is not None and record.state == rw2.ClaimState.TERMINAL
    rw2.validate_record(record)


def test_atomic_rename_fsync_order_and_corruption_fail_closed(tmp_path):
    root = tmp_path / "store"
    store = mp_support.CrossProcessJsonFileStore(root)
    job_id = "tsk_mporder0000001"
    ok, _ = store.compare_and_set(job_id, None, mp_support.make_record(job_id, "p0"))
    assert ok is True
    assert store.events == ["temp_fsync", "replace", "dir_fsync"]
    path = store.root / (rw2.sha256_hex(job_id) + ".json")
    path.write_text("{corrupt", encoding="utf-8")
    reopened = mp_support.CrossProcessJsonFileStore(root)
    with pytest.raises(rw2.Rw2StoreError):
        reopened.load(job_id)


def test_transaction_commit_failure_rolls_back_atomically():
    tx = mp_support.TransactionalMemoryStore(fail_commit=False)
    job_id = "tsk_mptx00000000001"
    old = mp_support.make_record(job_id, "p0")
    tx.begin(job_id, None, old)
    assert tx.commit() is True
    new = mp_support.make_record(job_id, "p1", version=2, token=2)
    tx.fail_commit = True
    tx.begin(job_id, 1, new)
    with pytest.raises(rw2.Rw2StoreError):
        tx.commit()
    assert tx.load(job_id) == old
    tx.fail_commit = False
    tx.begin(job_id, 1, new)
    assert tx.commit() is True
    assert tx.load(job_id) == new
    tx.begin(job_id, 2, mp_support.make_record(job_id, "p2", version=3, token=3))
    tx.rollback()
    assert tx.load(job_id) == new
