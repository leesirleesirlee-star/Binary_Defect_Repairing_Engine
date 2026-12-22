"""Serialization round-trip and process-restart tests for R-W2 reference model."""

from __future__ import annotations

import pytest

from pipeline.jobs import rw2_claim_model as rw2
from tests.jobs import rw2_test_support as support


def _clock(value: int = 1000):
    return support.FixedClock(value)


def _make_record(*, store=None, state: str = "terminal", job_id: str = "tsk_serial000000001"):
    store = store or support.InMemoryClaimStore()
    binding = support.make_binding(job_id=job_id)
    if state == "ready":
        coord = support.coordinator(
            store,
            support.AllowAuth(),
            support.ObservingExecutor(),
            _clock(),
            crash_hook=support.CrashOnce(rw2.AFTER_CLAIM),
        )
        with pytest.raises(support.SimulatedCrash):
            coord.submit(binding, {"approval_id": "test-only"}, "worker-1")
        support.coordinator(
            store, support.AllowAuth(), support.ObservingExecutor(), _clock(5000)
        ).recover(job_id)
        return store.load(job_id)
    if state == "terminal":
        support.coordinator(
            store, support.AllowAuth(), support.ObservingExecutor(), _clock()
        ).submit(binding, {"approval_id": "test-only"}, "worker-1")
        return store.load(job_id)
    if state == "quarantined":
        support.coordinator(
            store, support.AllowAuth(), support.ObservingExecutor(status="unknown"), _clock()
        ).submit(binding, {"approval_id": "test-only"}, "worker-1")
        return store.load(job_id)
    point = {
        "claimed": rw2.AFTER_CLAIM,
        "intent": rw2.AFTER_INTENT,
        "applying": rw2.AFTER_EXECUTOR,
        "outcome_recorded": rw2.BEFORE_TERMINAL,
        "outcome_unknown": rw2.AFTER_UNKNOWN,
    }[state]
    executor = support.ObservingExecutor(
        status="unknown" if state == "outcome_unknown" else "applied"
    )
    coord = support.coordinator(
        store,
        support.AllowAuth(),
        executor,
        _clock(),
        crash_hook=support.CrashOnce(point),
    )
    with pytest.raises(support.SimulatedCrash):
        coord.submit(binding, {"approval_id": "test-only"}, "worker-1")
    return store.load(job_id)


@pytest.mark.parametrize(
    "state",
    [
        "ready",
        "claimed",
        "intent",
        "applying",
        "outcome_recorded",
        "outcome_unknown",
        "quarantined",
        "terminal",
    ],
)
def test_serialization_roundtrip_every_state(state: str) -> None:
    record = _make_record(state=state)
    assert record is not None
    payload = rw2.serialize_record(record)
    restored = rw2.deserialize_record(payload)
    assert restored == record
    assert rw2.serialize_record(restored) == payload
    assert rw2.canonical_json(payload) == rw2.canonical_json(rw2.serialize_record(restored))
    rw2.validate_record(restored)


def test_serialized_record_strict_tamper_rejection() -> None:
    record = _make_record(state="terminal")
    payload = rw2.serialize_record(record)
    bad_payloads = []
    for key, value in (
        ("schema_version", "rw2-claim-record-v2"),
        ("claim_id", "clm_0000000000000000"),
        ("job_id", "tsk_other0000000000"),
        ("state", "BROKEN"),
        ("owner_id", 123),
        ("fencing_token", 0),
        ("version", 0),
        ("attempt_id", "att_0000000000000000"),
        ("outcome", None),
        ("reason_codes", "not-a-list"),
    ):
        item = dict(payload)
        item[key] = value
        bad_payloads.append(item)
    extra = dict(payload)
    extra["unknown_field"] = True
    bad_payloads.append(extra)
    missing = dict(payload)
    missing.pop("intent_sha256")
    bad_payloads.append(missing)
    binding_bad = dict(payload)
    binding_bad["binding"] = dict(payload["binding"], contract_sha256="0" * 64)
    bad_payloads.append(binding_bad)
    for bad in bad_payloads:
        with pytest.raises(rw2.InvariantError):
            rw2.deserialize_record(bad)


def test_intent_outcome_binding_roundtrip_and_tamper() -> None:
    store, executor = support.InMemoryClaimStore(), support.ObservingExecutor()
    binding = support.make_binding(job_id="tsk_serial000000002")
    support.coordinator(store, support.AllowAuth(), executor, _clock()).submit(
        binding, {"approval_id": "test-only"}, "worker-1"
    )
    intent = executor.calls[0]
    intent_payload = rw2.serialize_intent(intent)
    assert rw2.deserialize_intent(intent_payload) == intent
    for key, value in (
        ("operation_id", "op_tampered"),
        ("fencing_token", 2),
        ("schema_version", "v2"),
        ("intent_sha256", "0" * 64),
    ):
        bad = dict(intent_payload)
        bad[key] = value
        with pytest.raises(rw2.InvariantError):
            rw2.deserialize_intent(bad)
    binding_payload = rw2.serialize_binding(binding)
    assert rw2.deserialize_binding(binding_payload) == binding
    with pytest.raises(rw2.InvariantError):
        rw2.deserialize_binding(dict(binding_payload, policy_sha256=7))
    with pytest.raises(rw2.InvariantError):
        rw2.deserialize_binding(dict(binding_payload, extra="x"))
    for status in ("applied", "failed", "unknown"):
        outcome = rw2.ExecutionOutcome(status, "op_fixture", "digest", ("reason",))
        payload = rw2.serialize_outcome(outcome)
        assert rw2.deserialize_outcome(payload) == outcome
    with pytest.raises(rw2.InvariantError):
        rw2.deserialize_outcome(
            {
                "schema_version": rw2.OUTCOME_SCHEMA_VERSION,
                "status": "bogus",
                "operation_id": "op",
                "result_digest": "",
                "reason_codes": [],
            }
        )


def test_file_store_roundtrip_restart_and_corruption(tmp_path) -> None:
    root = tmp_path / "store"
    store = support.JsonFileClaimStore(root)
    binding = support.make_binding(job_id="tsk_filerestart0001")
    result = support.coordinator(
        store, support.AllowAuth(), support.ObservingExecutor(), _clock()
    ).submit(binding, {"approval_id": "test-only"}, "worker-1")
    assert result.ok is True and result.state == "TERMINAL"
    reopened = support.JsonFileClaimStore(root)
    record = reopened.load(binding.job_id)
    assert record is not None and record.state == rw2.ClaimState.TERMINAL
    assert rw2.serialize_record(record) == rw2.serialize_record(store.load(binding.job_id))
    # corrupt one file -> fail closed, never silently return a record
    path = reopened._path(binding.job_id)
    path.write_text("{not-json", encoding="utf-8")
    with pytest.raises(rw2.Rw2StoreError):
        reopened.load(binding.job_id)
    path.write_text(rw2.canonical_json({"schema_version": "bad"}), encoding="utf-8")
    with pytest.raises(rw2.Rw2StoreError):
        reopened.load(binding.job_id)


@pytest.mark.parametrize("point", rw2.CRASH_POINTS)
def test_restart_after_crash_before_and_after_recovery(tmp_path, point: str) -> None:
    root = tmp_path / ("crash-" + point)
    store = support.JsonFileClaimStore(root)
    auth = support.AllowAuth()
    status = "unknown" if point in rw2.UNKNOWN_OUTCOME_CRASH_POINTS else "applied"
    executor = support.ObservingExecutor(status=status)
    binding = support.make_binding(job_id="tsk_restart" + point.replace("_", "")[:10].ljust(9, "0"))
    coord = support.coordinator(
        store, auth, executor, _clock(1000), crash_hook=support.CrashOnce(point)
    )
    with pytest.raises(support.SimulatedCrash):
        coord.submit(binding, {"approval_id": "test-only"}, "worker-1")
    crashed_calls = len(executor.calls)
    # Discard coordinator and store instance; reconstruct from the durable files.
    restarted = support.JsonFileClaimStore(root)
    recovered = support.coordinator(restarted, auth, executor, _clock(100_000)).recover(
        binding.job_id
    )
    duplicate = support.coordinator(restarted, auth, executor, _clock(100_001)).submit(
        binding, {"approval_id": "test-only"}, "worker-2"
    )
    record = restarted.load(binding.job_id)
    if record is not None:
        rw2.validate_record(record)
        assert rw2.deserialize_record(rw2.serialize_record(record)) == record
    pre_intent = point in (rw2.BEFORE_CLAIM, rw2.AFTER_CLAIM, rw2.BEFORE_INTENT)
    post_unknown = point in rw2.UNKNOWN_OUTCOME_CRASH_POINTS
    outcome_or_terminal = point in (
        rw2.AFTER_OUTCOME_RECORDED,
        rw2.BEFORE_TERMINAL,
        rw2.AFTER_TERMINAL,
    )
    if pre_intent:
        assert recovered.state in ("NO_CLAIM", "READY")
        assert duplicate.ok is True and duplicate.state == "TERMINAL"
        assert duplicate.executor_invoked == 1
        assert len(executor.calls) == 1
    elif outcome_or_terminal:
        assert recovered.state == "TERMINAL"
        assert duplicate.state == "TERMINAL" and duplicate.executor_invoked == 0
        assert len(executor.calls) == 1
    else:
        assert recovered.state == "QUARANTINED"
        assert duplicate.state == "QUARANTINED" and duplicate.executor_invoked == 0
        expected_calls = (
            1
            if (
                post_unknown
                or point
                in (rw2.AFTER_EXECUTOR, rw2.BEFORE_OUTCOME_RECORDED, rw2.AFTER_OUTCOME_RECORDED)
            )
            else 0
        )
        assert crashed_calls == expected_calls
        assert len(executor.calls) == expected_calls
    assert record is not None
    if point in (rw2.BEFORE_CLAIM,):
        assert record.state == rw2.ClaimState.TERMINAL
