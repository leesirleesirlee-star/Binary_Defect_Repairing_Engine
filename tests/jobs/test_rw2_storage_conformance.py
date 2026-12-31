"""Storage conformance and CAS contract tests for R-W2 reference model (mock stores only)."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from pipeline.jobs import rw2_claim_model as rw2
from tests.jobs import rw2_test_support as support


def _base_record(
    job_id="tsk_conformance0001",
    *,
    version=1,
    token=1,
    state=rw2.ClaimState.CLAIMED,
    owner="worker-1",
):
    binding = support.make_binding(job_id=job_id)
    claim_id = "clm_" + rw2.sha256_hex(job_id + chr(10) + binding.lineage_sha256())[:16]
    attempt_id = "att_" + rw2.sha256_hex(f"{claim_id}:{token}")[:16]
    record = rw2.ClaimRecord(
        claim_id=claim_id,
        job_id=job_id,
        binding=binding,
        state=state,
        owner_id=owner,
        fencing_token=token,
        lease_ttl_s=60,
        lease_expires_at=1060,
        version=version,
        attempt_id=attempt_id,
    )
    rw2.validate_record(record)
    return record


@pytest.fixture(params=["memory", "file"])
def store(request, tmp_path):
    if request.param == "memory":
        return support.InMemoryClaimStore()
    return support.JsonFileClaimStore(tmp_path / "store")


def test_create_if_absent_duplicate_cas_and_read_after_write(store) -> None:
    record = _base_record()
    assert store.load(record.job_id) is None
    ok, stored = store.compare_and_set(record.job_id, None, record)
    assert ok is True and stored == record
    ok2, current = store.compare_and_set(record.job_id, None, record)
    assert ok2 is False and current == record
    assert store.load(record.job_id) == record
    updated = rw2.replace(
        record,
        version=2,
        owner_id="worker-2",
        fencing_token=2,
        attempt_id="att_" + rw2.sha256_hex(record.claim_id + ":2")[:16],
    )
    ok3, stored3 = store.compare_and_set(record.job_id, 1, updated)
    assert ok3 is True and stored3 == updated
    # stale expected_version is rejected and returns current
    ok4, current4 = store.compare_and_set(record.job_id, 1, updated)
    assert ok4 is False and current4 == updated
    assert store.load(record.job_id) == updated


@pytest.mark.parametrize("kind", ["memory", "file"])
def test_concurrent_create_has_one_winner(kind, tmp_path) -> None:
    store = (
        support.InMemoryClaimStore()
        if kind == "memory"
        else support.JsonFileClaimStore(tmp_path / "store")
    )
    record = _base_record(job_id="tsk_concurrent00001")
    barrier = threading.Barrier(8)
    results = []

    def worker(i):
        barrier.wait(timeout=10)
        candidate = rw2.replace(record, owner_id=f"w{i}")
        results.append(store.compare_and_set(record.job_id, None, candidate)[0])

    with ThreadPoolExecutor(max_workers=8) as pool:
        for f in [pool.submit(worker, i) for i in range(8)]:
            f.result(timeout=20)
    assert results.count(True) == 1
    assert results.count(False) == 7
    assert store.load(record.job_id) is not None


def test_stale_fencing_token_and_version_rejected(store) -> None:
    record = _base_record(job_id="tsk_fencingconf0001")
    assert store.compare_and_set(record.job_id, None, record)[0] is True
    stale = rw2.replace(record, version=2, owner_id="stale-worker")
    newer = rw2.replace(
        record,
        version=2,
        owner_id="new-worker",
        fencing_token=2,
        attempt_id="att_" + rw2.sha256_hex(record.claim_id + ":2")[:16],
    )
    assert store.compare_and_set(record.job_id, 1, newer)[0] is True
    ok, current = store.compare_and_set(record.job_id, 1, stale)
    assert ok is False and current == newer
    assert current.fencing_token == 2


def test_restart_durability_and_serialization_fidelity(tmp_path) -> None:
    root = tmp_path / "store"
    store = support.JsonFileClaimStore(root)
    record = _base_record(job_id="tsk_restartconf0001")
    assert store.compare_and_set(record.job_id, None, record)[0] is True
    reopened = support.JsonFileClaimStore(root)
    loaded = reopened.load(record.job_id)
    assert loaded == record
    assert rw2.serialize_record(loaded) == rw2.serialize_record(record)
    assert [p.name for p in root.iterdir() if p.suffix == ".tmp"] == []


def test_file_store_failure_is_atomic_and_corruption_fails_closed(tmp_path) -> None:
    root = tmp_path / "store"
    store = support.JsonFileClaimStore(root)
    record = _base_record(job_id="tsk_storefailconf001")
    assert store.compare_and_set(record.job_id, None, record)[0] is True
    before = store.load(record.job_id)
    store.fail_writes = True
    with pytest.raises(rw2.Rw2StoreError):
        store.compare_and_set(record.job_id, 1, rw2.replace(record, version=2, owner_id="w2"))
    assert store.load(record.job_id) == before
    store.fail_writes = False
    path = store._path(record.job_id)
    path.write_text("{broken", encoding="utf-8")
    with pytest.raises(rw2.Rw2StoreError):
        store.load(record.job_id)
    path.write_text(rw2.canonical_json({"schema_version": "bad"}), encoding="utf-8")
    with pytest.raises(rw2.Rw2StoreError):
        store.load(record.job_id)
