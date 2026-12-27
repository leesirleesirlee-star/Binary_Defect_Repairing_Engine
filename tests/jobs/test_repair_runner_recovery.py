"""Tests for Runner-2 recovery authorization gate (task-223, scratch).

10 scenario groups + state machine + TOCTOU; no durable outbox; no PR changes.
"""

from __future__ import annotations

import copy
import threading

import pytest

from pipeline.jobs import repair_runner_recovery as rg

NOW = "2026-12-27T14:00:00Z"
JOB = "tsk_0123456789abcdef"
FP = "b" * 64
BIN = "a" * 64
CON = "c" * 64
POLICY = "policy-r7"
APPROVAL_ID = "ap-1"


def _binding(**over):
    d = {
        "binary_sha256": BIN,
        "contract_sha256": CON,
        "defect_class": "cwe-121",
        "policy_revision": POLICY,
    }
    d.update(over)
    return d


def _record(status="active", **over):
    rec = {
        "approval_id": APPROVAL_ID,
        "job_id": JOB,
        "request_fingerprint": FP,
        "status": status,
        "valid": True,
        "expires_at": "2026-12-28T14:00:00Z",
        **_binding(),
    }
    rec.update(over)
    rec["record_sha256"] = rg.approval_record_sha256(rec)
    return rec


def _intent(rec, **over):
    d = {
        "approval_id": rec["approval_id"],
        "job_id": rec["job_id"],
        "request_fingerprint": rec["request_fingerprint"],
        "approval_record_sha256": rg.approval_record_sha256(rec),
        **_binding(),
    }
    d.update(over)
    return d


def _state(stage="approved", rec=None, **over):
    rec = rec or _record()
    st = {
        "kind": "RunnerJobStateV1",
        "schema_version": 1,
        "job_id": JOB,
        "request_fingerprint": FP,
        "stage": stage,
        "enabled": True,
        "approval_intent": _intent(rec),
        "apply_idempotency_key": "e" * 64,
        "apply_intent": {"action": "apply"},
        "applied_record": None,
        "approval": {"status": "active", "valid": True},
    }
    st.update(over)
    return st


class Provider:
    def __init__(self, records=None, exc=None):
        self.records = list(records) if isinstance(records, list) else records
        self.exc = exc
        self.calls = 0
        self.queries = []

    def __call__(self, query):
        self.calls += 1
        self.queries.append(query)
        if self.exc is not None:
            raise self.exc
        if isinstance(self.records, list):
            return copy.deepcopy(self.records[min(self.calls - 1, len(self.records) - 1)])
        return copy.deepcopy(self.records)


class RecordingApplyPort:
    def __init__(self):
        self.calls = []
        self.effects = []

    def apply(self, intent, key):
        self.calls.append((dict(intent), key))
        eff = {"applied": True, "effect_seq": len(self.effects) + 1, "idempotency_key": key}
        self.effects.append(eff)
        return eff


class RevokingApplyPort(RecordingApplyPort):
    def __init__(self, provider):
        super().__init__()
        self.provider = provider

    def apply(self, intent, key):
        self.provider.records = _record(status="revoked")
        return super().apply(intent, key)


class IdempotentApplyPort:
    def __init__(self):
        self.lock = threading.Lock()
        self.effects = {}
        self.calls = 0

    def apply(self, intent, key):
        with self.lock:
            self.calls += 1
            if key not in self.effects:
                self.effects[key] = {
                    "applied": True,
                    "effect_seq": len(self.effects) + 1,
                    "idempotency_key": key,
                }
            return dict(self.effects[key])


class AtomicCheckApplyPort:
    """ApplyPort with atomic check-and-apply: re-reads approval under its own boundary."""

    def __init__(self, provider, *, key):
        self.provider = provider
        self.key = key
        self.lock = threading.Lock()
        self.effects = {}
        self.atomic_calls = 0
        self.rejected = 0

    def apply(self, intent, key):
        raise AssertionError("non-atomic apply must not be used when check_and_apply exists")

    def check_and_apply(
        self, *, apply_intent, idempotency_key, approval_provider, expected_intent, now
    ):
        with self.lock:
            self.atomic_calls += 1
            rec = approval_provider({"job_id": expected_intent["job_id"]})
            if (
                not isinstance(rec, dict)
                or str(rec.get("status", "")).lower() != "active"
                or rec.get("valid") is False
            ):
                self.rejected += 1
                raise RuntimeError("approval_revoked_at_atomic_boundary")
            if idempotency_key not in self.effects:
                self.effects[idempotency_key] = {
                    "applied": True,
                    "effect_seq": len(self.effects) + 1,
                    "idempotency_key": idempotency_key,
                    "atomic": True,
                }
            return dict(self.effects[idempotency_key])


# 1. revoke before apply
def test_01_revoke_before_apply_blocks_apply():
    rec = _record(status="revoked")
    st = _state(rec=rec)
    prov = Provider(rec)
    port = RecordingApplyPort()
    d = rg.recheck_recovery_authorization(state=st, approval_provider=prov, now=NOW)
    assert (
        d["authorization_state"] == rg.APPROVAL_REVOKED
        and not d["allowed"]
        and d["fail_closed"]
        and d["quarantine"]
        and not d["apply_allowed"]
    )
    out = rg.apply_with_recovery_gate(state=st, approval_provider=prov, now=NOW, apply_port=port)
    assert out["apply_invoked"] is False and port.calls == []
    assert d["persisted_approval_is_historical_only"] is True


# 2. valid then revoked before apply (TOCTOU) + revocation after external apply started
def test_02_valid_then_revoke_before_apply_toctou_and_after_started():
    rec = _record()
    st = _state(rec=rec)
    prov = Provider([rec, _record(status="revoked")])
    port = RecordingApplyPort()
    prep = rg.recheck_recovery_authorization(state=st, approval_provider=prov, now=NOW)
    assert (
        prep["authorization_state"] == rg.APPROVAL_VALID
        and prep["apply_allowed"] is True
        and prep["allowed"] is True
    )
    out = rg.apply_with_recovery_gate(state=st, approval_provider=prov, now=NOW, apply_port=port)
    assert (
        out["pre_apply_decision"]["authorization_state"] == rg.APPROVAL_REVOKED
        and out["apply_invoked"] is False
        and port.calls == []
    )
    # revocation observed only after external apply started: cannot claim prevention/rollback
    prov2 = Provider(_record())
    port2 = RevokingApplyPort(prov2)
    out2 = rg.apply_with_recovery_gate(state=st, approval_provider=prov2, now=NOW, apply_port=port2)
    assert (
        out2["apply_invoked"] is True
        and out2["apply_result"]["applied"] is True
        and len(port2.effects) == 1
    )
    assert out2["post_apply_authorization_state"] == rg.APPROVAL_REVOKED
    assert "cannot be prevented or undone" in out2["toctou_note"]


# 3. restart revoked / expired with persisted APPROVED snapshot
@pytest.mark.parametrize("stage", ["approved", "apply_intent_recorded"])
def test_03_restart_revoked_and_expired(stage):
    for rec, expected in [
        (_record(status="revoked"), rg.APPROVAL_REVOKED),
        (_record(expires_at="2020-01-01T00:00:00Z"), rg.APPROVAL_EXPIRED),
    ]:
        st = _state(
            stage=stage,
            rec=rec,
            approval={"status": "active", "valid": True},
            approval_verified=True,
        )
        prov = Provider(rec)
        port = RecordingApplyPort()
        d = rg.recheck_recovery_authorization(state=st, approval_provider=prov, now=NOW)
        assert d["authorization_state"] == expected and not d["allowed"] and d["quarantine"]
        out = rg.apply_with_recovery_gate(
            state=st, approval_provider=prov, now=NOW, apply_port=port
        )
        assert out["apply_invoked"] is False and port.calls == []


# 4. approval source unavailable + unknown/missing
def test_04_source_unavailable_and_unknown_fail_closed():
    rec = _record()
    st = _state(rec=rec)
    cases = [
        (Provider(exc=TimeoutError("source down")), rg.APPROVAL_SOURCE_UNAVAILABLE),
        (None, rg.APPROVAL_SOURCE_UNAVAILABLE),
        (Provider(None), rg.APPROVAL_UNKNOWN),
        (Provider(_record(status="pending")), rg.APPROVAL_UNKNOWN),
        (Provider(_record(status="weird-state")), rg.APPROVAL_UNKNOWN),
        (Provider(_record(expires_at="not-a-timestamp")), rg.APPROVAL_UNKNOWN),
    ]
    for prov, expected in cases:
        d = rg.recheck_recovery_authorization(state=st, approval_provider=prov, now=NOW)
        assert (
            d["authorization_state"] == expected
            and not d["allowed"]
            and d["fail_closed"]
            and d["quarantine"]
            and not d["apply_allowed"]
        ), (expected, d)
        port = RecordingApplyPort()
        out = rg.apply_with_recovery_gate(
            state=st, approval_provider=prov, now=NOW, apply_port=port
        )
        assert out["apply_invoked"] is False and port.calls == []
    # missing persisted intent / missing binding fields -> fail closed UNKNOWN
    st_missing = dict(st)
    st_missing.pop("approval_intent")
    d = rg.recheck_recovery_authorization(
        state=st_missing, approval_provider=Provider(rec), now=NOW
    )
    assert d["authorization_state"] == rg.APPROVAL_UNKNOWN and not d["allowed"]
    d2 = rg.recheck_recovery_authorization(
        state=st,
        approval_provider=Provider(rec),
        now=NOW,
        expected_intent={**_intent(rec), "policy_revision": ""},
    )
    assert d2["authorization_state"] == rg.APPROVAL_UNKNOWN and not d2["allowed"]


# 5. binding modified (target/binary/contract/policy/job/request)
def test_05_binding_modified_fails_closed():
    base = _record()
    for field, value in [
        ("binary_sha256", "1" * 64),
        ("contract_sha256", "2" * 64),
        ("defect_class", "cwe-999"),
        ("policy_revision", "policy-r8"),
        ("job_id", "tsk_ffffffffffffffff"),
        ("request_fingerprint", "f" * 64),
    ]:
        modified = _record(**{field: value})
        intent = _intent(base)  # original persisted binding
        intent["approval_record_sha256"] = rg.approval_record_sha256(modified)
        st = _state(rec=modified, approval_intent=intent)
        prov = Provider(modified)
        port = RecordingApplyPort()
        d = rg.recheck_recovery_authorization(state=st, approval_provider=prov, now=NOW)
        assert (
            d["authorization_state"] == rg.APPROVAL_BINDING_MISMATCH
            and not d["allowed"]
            and d["fail_closed"]
        ), (field, d)
        out = rg.apply_with_recovery_gate(
            state=st, approval_provider=prov, now=NOW, apply_port=port
        )
        assert out["apply_invoked"] is False and port.calls == []


# 6. record hash mismatch / self-hash mismatch
def test_06_record_hash_mismatch_fails_closed():
    rec = _record()
    _state(rec=rec)
    intent_bad = _intent(rec)
    intent_bad["approval_record_sha256"] = "0" * 64
    st_bad = _state(rec=rec, approval_intent=intent_bad)
    d = rg.recheck_recovery_authorization(state=st_bad, approval_provider=Provider(rec), now=NOW)
    assert d["authorization_state"] == rg.APPROVAL_BINDING_MISMATCH and not d["allowed"]
    port = RecordingApplyPort()
    out = rg.apply_with_recovery_gate(
        state=st_bad, approval_provider=Provider(rec), now=NOW, apply_port=port
    )
    assert out["apply_invoked"] is False and port.calls == []
    rec_self = _record()
    rec_self["record_sha256"] = "9" * 64
    d2 = rg.recheck_recovery_authorization(
        state=_state(rec=rec_self), approval_provider=Provider(rec_self), now=NOW
    )
    assert d2["authorization_state"] == rg.APPROVAL_BINDING_MISMATCH and not d2["allowed"]


# 7. two recovery workers with idempotent ApplyPort (no durable outbox)
def test_07_two_recovery_workers_use_idempotent_apply_port():
    rec = _record()
    st = _state(rec=rec)
    prov = Provider(rec)
    port = IdempotentApplyPort()
    barrier = threading.Barrier(2)
    results = []

    def worker():
        barrier.wait()
        results.append(
            rg.apply_with_recovery_gate(state=st, approval_provider=prov, now=NOW, apply_port=port)
        )

    ts = [threading.Thread(target=worker) for _ in range(2)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(results) == 2 and all(r["apply_invoked"] for r in results)
    assert len(port.effects) == 1 and port.calls == 2
    assert {r["apply_result"]["effect_seq"] for r in results} == {1}
    assert all(r["pre_apply_decision"]["authorization_state"] == rg.APPROVAL_VALID for r in results)


# 8. superseded
def test_08_superseded_fails_closed():
    for rec in [_record(status="superseded"), _record(superseded=True)]:
        st = _state(rec=rec)
        prov = Provider(rec)
        port = RecordingApplyPort()
        d = rg.recheck_recovery_authorization(state=st, approval_provider=prov, now=NOW)
        assert (
            d["authorization_state"] == rg.APPROVAL_SUPERSEDED
            and not d["allowed"]
            and d["quarantine"]
        )
        out = rg.apply_with_recovery_gate(
            state=st, approval_provider=prov, now=NOW, apply_port=port
        )
        assert out["apply_invoked"] is False and port.calls == []


# 9. changing approval states across repeated recoveries
#    (always revalidated; persisted APPROVED historical)
def test_09_changing_approval_states_always_rechecked():
    valid = _record()
    revoked = _record(status="revoked")
    expired = _record(expires_at="2020-01-01T00:00:00Z")
    superseded = _record(status="superseded")
    valid2 = _record()
    prov = Provider([valid, revoked, expired, superseded, valid2])
    st = _state(
        rec=valid, approval={"status": "active", "valid": True}, approval_verified=True
    )  # stale APPROVED snapshot must be ignored
    outcomes = [
        rg.recheck_recovery_authorization(state=st, approval_provider=prov, now=NOW)
        for _ in range(5)
    ]
    got = [d["authorization_state"] for d in outcomes]
    assert got == [
        rg.APPROVAL_VALID,
        rg.APPROVAL_REVOKED,
        rg.APPROVAL_EXPIRED,
        rg.APPROVAL_SUPERSEDED,
        rg.APPROVAL_VALID,
    ], got
    assert [d["apply_allowed"] for d in outcomes] == [True, False, False, False, True]
    assert prov.calls == 5
    # apply again after VALID at end: allowed
    port = RecordingApplyPort()
    out = rg.apply_with_recovery_gate(state=st, approval_provider=prov, now=NOW, apply_port=port)
    assert out["apply_invoked"] is True and len(port.calls) == 1


# 10. state machine invariants + atomic check-and-apply TOCTOU boundary
def test_10_state_machine_and_atomic_check_and_apply():
    sm = rg.state_machine()
    assert (
        set(sm["states"]) == set(rg.AUTH_STATES)
        and sm["initial_state"] == rg.APPROVAL_RECHECK_REQUIRED
    )
    assert sm["apply_allowed_only_in"] == [rg.APPROVAL_VALID]
    assert set(sm["fail_closed_states"]) == set(rg.FAIL_CLOSED_STATES)
    assert set(sm["transitions"][rg.APPROVAL_RECHECK_REQUIRED]) == set(rg.DECISION_STATES)
    for decision in rg.DECISION_STATES:
        assert sm["transitions"][decision] == [rg.APPROVAL_RECHECK_REQUIRED]
    assert (
        sm["persisted_approved_is_historical_only"] is True
        and sm["recheck_on_every_recovery"] is True
    )
    # atomic port rechecks at its own boundary; provider returns valid pre-check
    # then revoked at atomic apply -> port rejects, no effect
    valid = _record()
    revoked = _record(status="revoked")
    prov = Provider([valid, revoked])
    st = _state(rec=valid)
    port = AtomicCheckApplyPort(prov, key="e" * 64)
    out = rg.apply_with_recovery_gate(state=st, approval_provider=prov, now=NOW, apply_port=port)
    assert out["atomic_check_and_apply"] is True and out["apply_invoked"] is False
    assert "approval_revoked_at_atomic_boundary" in (out.get("apply_error") or "")
    assert port.atomic_calls == 1 and port.rejected == 1 and port.effects == {}
    # non-atomic TOCTOU with atomic port valid: one effect and atomic flag
    prov2 = Provider(valid)
    port2 = AtomicCheckApplyPort(prov2, key="e" * 64)
    out2 = rg.apply_with_recovery_gate(
        state=_state(rec=valid), approval_provider=prov2, now=NOW, apply_port=port2
    )
    assert (
        out2["apply_invoked"] is True
        and out2["atomic_check_and_apply"] is True
        and len(port2.effects) == 1
    )
    assert out2["post_apply_authorization_state"] == rg.APPROVAL_VALID
