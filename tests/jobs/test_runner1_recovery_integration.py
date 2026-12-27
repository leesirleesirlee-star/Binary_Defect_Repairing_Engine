"""Integration tests for Runner-1 local composition + Runner-2 recovery gate."""

from __future__ import annotations

import copy
import json

from pipeline.jobs import repair_runner_recovery as rg
from tests.jobs.fixtures import runner1_recovery_integration as integ
from tests.jobs.fixtures.runner1_local_composition import (
    LOCAL_ADAPTER_IDS,
    LocalAdapterBinding,
    build_local_composition_document,
    compose_local_runner1,
    default_local_registry,
)

NOW = "2026-12-27T16:00:00Z"
JOB = "tsk_0123456789abcdef"
FP = "b" * 64
BIN = "a" * 64
CON = "c" * 64
POLICY = "policy-r7"
KEY = "e" * 64


def _record(status="active", **over):
    rec = {
        "approval_id": "ap-1",
        "job_id": JOB,
        "request_fingerprint": FP,
        "status": status,
        "valid": True,
        "expires_at": "2099-01-01T00:00:00Z",
        "binary_sha256": BIN,
        "contract_sha256": CON,
        "defect_class": "cwe-121",
        "policy_revision": POLICY,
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
        "binary_sha256": rec["binary_sha256"],
        "contract_sha256": rec["contract_sha256"],
        "defect_class": rec["defect_class"],
        "policy_revision": rec["policy_revision"],
    }
    d.update(over)
    return d


def _state(rec=None, *, stage="apply_intent_recorded", intent=None, **over):
    rec = rec or _record()
    st = integ.build_recovery_state(
        job_id=JOB,
        request_fingerprint=FP,
        approval_intent=intent if intent is not None else _intent(rec),
        apply_idempotency_key=KEY,
        stage=stage,
    )
    st.update(over)
    return st


def _write(tmp, state):
    path = tmp / "recovery-state.json"
    integ.persist_state(path, state)
    return path


class Provider:
    def __init__(self, records=None, exc=None):
        self.records = list(records) if isinstance(records, list) else records
        self.exc = exc
        self.calls = 0

    def __call__(self, query=None):
        self.calls += 1
        if self.exc is not None:
            raise self.exc
        if isinstance(self.records, list):
            return copy.deepcopy(self.records[min(self.calls - 1, len(self.records) - 1)])
        return copy.deepcopy(self.records)


class RecordingApplyPort:
    def __init__(self):
        self.calls = 0
        self.effects = []

    def apply(self, intent, idempotency_key):
        self.calls += 1
        eff = {"applied": True, "artifact_sha256": "c" * 64, "idempotency_key": idempotency_key}
        self.effects.append(eff)
        return dict(eff)


class IdempotentApplyPort:
    def __init__(self):
        self.calls = 0
        self.receipts = {}

    def apply(self, intent, idempotency_key):
        self.calls += 1
        if idempotency_key not in self.receipts:
            self.receipts[idempotency_key] = {
                "applied": True,
                "artifact_sha256": "c" * 64,
                "idempotency_key": idempotency_key,
            }
        return dict(self.receipts[idempotency_key])


class AtomicPort(IdempotentApplyPort):
    def __init__(self, provider, *, reject=False):
        super().__init__()
        self.provider = provider
        self.reject = reject
        self.atomic_calls = 0

    def apply(self, intent, idempotency_key):
        raise AssertionError("non-atomic apply must not be called")

    def check_and_apply(
        self, *, apply_intent, idempotency_key, approval_provider, expected_intent, now
    ):
        self.atomic_calls += 1
        rec = approval_provider({"job_id": expected_intent.get("job_id")})
        if (
            self.reject
            or not isinstance(rec, dict)
            or str(rec.get("status", "")).lower() != "active"
        ):
            raise RuntimeError("approval_revoked_at_atomic_boundary")
        return super().apply(apply_intent, idempotency_key)


def _doc(enabled=True):
    return build_local_composition_document(enabled=enabled)


def test_approved_recovery_applies_once_and_completes(tmp_path):
    st = _state(_record())
    path = _write(tmp_path, st)
    prov = Provider(_record())
    port = RecordingApplyPort()
    res = integ.run_local_recovery_apply(
        state_path=path,
        now=NOW,
        composition_document=_doc(True),
        approval_provider=prov,
        apply_port=port,
    )
    assert (
        res["status"] == "completed"
        and res["apply_invoked"] is True
        and res["runner_stage"] == "completed"
    )
    assert port.calls == 1 and len(port.effects) == 1 and prov.calls >= 2
    assert res["authorization_state"] == rg.APPROVAL_VALID
    assert res["local_test_only"] is True and res["production_claim"] is False
    persisted = integ.load_state(path)
    assert persisted["stage"] == "completed" and persisted["applied_record"]["applied"] is True
    history = persisted["authorization_history"]
    assert [a["stage"] for a in history] == [
        "recovery_authorization",
        "pre_apply",
        "apply",
    ]
    for entry in history:
        assert set(rg.RECOVERY_AUDIT_FIELDS) <= set(entry)
        assert entry["job_id"] == JOB
        assert entry["approval_binding"]["job_id"] == JOB
        assert entry["approval_binding"]["request_fingerprint"] == FP
        assert entry["approval_binding"]["approval_id"] == "ap-1"
        assert entry["approval_binding"]["binary_sha256"] == BIN
        assert entry["approval_binding"]["contract_sha256"] == CON
        assert entry["approval_binding"]["defect_class"] == "cwe-121"
        assert entry["approval_binding"]["policy_revision"] == POLICY
        assert entry["approval_record"]["approval_id"] == "ap-1"
        assert entry["approval_record_sha256"] == rg.approval_record_sha256(
            entry["approval_record"]
        )
        assert entry["authorization_state"] == rg.APPROVAL_VALID
        assert entry["recheck_at"] == NOW
        assert entry["apply_idempotency_key"] == KEY
    assert history[0]["apply_result"] is None
    assert history[1]["apply_result"] is None
    assert history[2]["apply_result"] == {
        "applied": True,
        "artifact_sha256": "c" * 64,
        "idempotency_key": KEY,
    }


def test_local_composition_approval_and_apply_adapters_bridge(tmp_path):
    doc = _doc(True)
    comp = compose_local_runner1(doc)
    intent = {
        "approval_id": "local-test-approval-1",
        "job_id": JOB,
        "request_fingerprint": FP,
        "binary_sha256": BIN,
        "contract_sha256": CON,
        "defect_class": "cwe-121",
        "policy_revision": POLICY,
    }
    preview_source = integ.LocalCompositionApprovalSource(comp.adapters["approval"], intent)
    rec = preview_source.preview()
    intent = _intent(rec)
    state = _state(rec, intent=intent)
    path = _write(tmp_path, state)
    source = integ.LocalCompositionApprovalSource(comp.adapters["approval"], intent)
    res = integ.run_local_recovery_apply(
        state_path=path,
        now=NOW,
        composition_document=doc,
        approval_provider=source,
        apply_port=comp.adapters["apply"],
    )
    assert res["status"] == "completed" and res["apply_invoked"] is True
    assert (
        comp.adapters["approval"].calls >= 1
        and comp.adapters["apply"].calls == 1
        and len(comp.adapters["apply"].receipts) == 1
    )


def test_revoked_before_recovery_apply_zero(tmp_path):
    rec = _record(status="revoked")
    path = _write(tmp_path, _state(rec))
    port = RecordingApplyPort()
    res = integ.run_local_recovery_apply(
        state_path=path,
        now=NOW,
        composition_document=_doc(True),
        approval_provider=Provider(rec),
        apply_port=port,
    )
    assert (
        res["status"] == "quarantined"
        and res["fail_closed"] is True
        and res["authorization_state"] == rg.APPROVAL_REVOKED
    )
    assert res["apply_invoked"] is False and port.calls == 0


def test_toctou_valid_then_revoke_immediately_before_apply(tmp_path):
    valid = _record()
    revoked = _record(status="revoked")
    path = _write(tmp_path, _state(valid))
    prov = Provider([valid, revoked])
    port = RecordingApplyPort()
    res = integ.run_local_recovery_apply(
        state_path=path,
        now=NOW,
        composition_document=_doc(True),
        approval_provider=prov,
        apply_port=port,
    )
    assert (
        res["status"] == "quarantined"
        and res["authorization_state"] == rg.APPROVAL_REVOKED
        and port.calls == 0
    )
    hist = integ.load_state(path)["authorization_history"]
    assert [a["authorization_state"] for a in hist] == [rg.APPROVAL_VALID, rg.APPROVAL_REVOKED]
    assert [a["stage"] for a in hist] == ["recovery_authorization", "pre_apply"]


def test_fail_closed_matrix_revoked_expired_superseded_unknown_source_binding_hash(tmp_path):
    valid = _record()
    cases = []
    cases.append(
        (
            "expired",
            _record(expires_at="2020-01-01T00:00:00Z"),
            _state(_record(expires_at="2020-01-01T00:00:00Z")),
            rg.APPROVAL_EXPIRED,
        )
    )
    cases.append(
        (
            "superseded",
            _record(status="superseded"),
            _state(_record(status="superseded")),
            rg.APPROVAL_SUPERSEDED,
        )
    )
    cases.append(
        (
            "unknown",
            _record(status="pending"),
            _state(_record(status="pending")),
            rg.APPROVAL_UNKNOWN,
        )
    )
    modified = _record(defect_class="cwe-999")
    intent_b = _intent(valid)
    intent_b["approval_record_sha256"] = rg.approval_record_sha256(modified)
    cases.append(
        ("binding", modified, _state(modified, intent=intent_b), rg.APPROVAL_BINDING_MISMATCH)
    )
    bad_intent = _intent(valid)
    bad_intent["approval_record_sha256"] = "0" * 64
    cases.append(("hash", valid, _state(valid, intent=bad_intent), rg.APPROVAL_BINDING_MISMATCH))
    for label, rec, state, expected in cases:
        sub = tmp_path / label
        sub.mkdir()
        path = _write(sub, state)
        port = RecordingApplyPort()
        res = integ.run_local_recovery_apply(
            state_path=path,
            now=NOW,
            composition_document=_doc(True),
            approval_provider=Provider(rec),
            apply_port=port,
        )
        assert (
            res["status"] == "quarantined"
            and res["authorization_state"] == expected
            and port.calls == 0
            and res["apply_invoked"] is False
        ), (label, res)
        assert res["fail_closed"] is True and res["quarantine"] is True
    # source unavailable
    sub = tmp_path / "source"
    sub.mkdir()
    path = _write(sub, _state(valid))
    port = RecordingApplyPort()
    res = integ.run_local_recovery_apply(
        state_path=path,
        now=NOW,
        composition_document=_doc(True),
        approval_provider=Provider(exc=TimeoutError("down")),
        apply_port=port,
    )
    assert (
        res["status"] == "quarantined"
        and res["authorization_state"] == rg.APPROVAL_SOURCE_UNAVAILABLE
        and port.calls == 0
    )


def test_duplicate_recovery_no_duplicate_effect_with_idempotent_port(tmp_path):
    rec = _record()
    path = _write(tmp_path, _state(rec))
    prov = Provider(rec)
    port = IdempotentApplyPort()
    first = integ.run_local_recovery_apply(
        state_path=path,
        now=NOW,
        composition_document=_doc(True),
        approval_provider=prov,
        apply_port=port,
    )
    calls_after_first = port.calls
    prov_after_first = prov.calls
    second = integ.run_local_recovery_apply(
        state_path=path,
        now="2026-12-27T16:05:00Z",
        composition_document=_doc(True),
        approval_provider=prov,
        apply_port=port,
    )
    assert (
        first["status"] == "completed"
        and second["status"] == "completed_duplicate"
        and second["duplicate"] is True
    )
    assert (
        second["apply_invoked"] is False
        and port.calls == calls_after_first
        and prov.calls == prov_after_first + 1
    )
    assert second["authorization_state"] == rg.APPROVAL_VALID
    assert second["authorization_current"] is True
    assert len(port.receipts) == 1 and port.calls == 1


def test_crash_after_apply_before_completion_never_reapplies(tmp_path):
    rec = _record()
    st = _state(rec)
    applied = {"applied": True, "artifact_sha256": "c" * 64, "idempotency_key": KEY}
    st["stage"] = "applied"
    st["applied_record"] = applied
    path = _write(tmp_path, st)
    prov = Provider(rec)
    port = IdempotentApplyPort()
    res = integ.run_local_recovery_apply(
        state_path=path,
        now=NOW,
        composition_document=_doc(True),
        approval_provider=prov,
        apply_port=port,
    )
    assert (
        res["status"] == "completed"
        and res["apply_invoked"] is False
        and res["runner_stage"] == "completed"
    )
    persisted = integ.load_state(path)
    assert port.calls == 0 and prov.calls == 1 and persisted["stage"] == "completed"
    assert persisted["authorization_history"][-1]["stage"] == "applied_completion_authorization"


def test_applied_recovery_requeries_and_blocks_completion_after_revocation(tmp_path):
    valid = _record()
    revoked = _record(status="revoked")
    st = _state(valid)
    applied = {"applied": True, "artifact_sha256": "c" * 64, "idempotency_key": KEY}
    st["stage"] = "applied"
    st["applied_record"] = applied
    path = _write(tmp_path, st)
    prov = Provider(revoked)
    port = IdempotentApplyPort()
    res = integ.run_local_recovery_apply(
        state_path=path,
        now=NOW,
        composition_document=_doc(True),
        approval_provider=prov,
        apply_port=port,
    )
    assert (
        res["status"] == "quarantined"
        and res["authorization_state"] == rg.APPROVAL_REVOKED
        and res["apply_invoked"] is False
        and res["fail_closed"] is True
    )
    assert prov.calls == 1 and port.calls == 0
    persisted = integ.load_state(path)
    assert persisted["stage"] == "applied"
    assert persisted["applied_record"] == applied
    entry = persisted["authorization_history"][-1]
    assert entry["stage"] == "applied_completion_authorization"
    assert set(rg.RECOVERY_AUDIT_FIELDS) <= set(entry)
    assert entry["approval_record"]["status"] == "revoked"
    assert entry["approval_record_sha256"] == rg.approval_record_sha256(revoked)
    assert entry["authorization_state"] == rg.APPROVAL_REVOKED


def test_completed_duplicate_reports_current_not_historical_authorization(tmp_path):
    valid = _record()
    revoked = _record(status="revoked")
    st = _state(valid)
    st["stage"] = "completed"
    st["runner_stage"] = "completed"
    st["applied_record"] = {
        "applied": True,
        "artifact_sha256": "c" * 64,
        "idempotency_key": KEY,
    }
    st["authorization_state"] = rg.APPROVAL_VALID
    path = _write(tmp_path, st)
    prov = Provider(revoked)
    port = IdempotentApplyPort()
    res = integ.run_local_recovery_apply(
        state_path=path,
        now=NOW,
        composition_document=_doc(True),
        approval_provider=prov,
        apply_port=port,
    )
    assert res["status"] == "completed_duplicate"
    assert res["authorization_state"] == rg.APPROVAL_REVOKED
    assert res["authorization_current"] is False
    assert res["fail_closed"] is True
    assert res["apply_invoked"] is False
    assert prov.calls == 1 and port.calls == 0
    entry = integ.load_state(path)["authorization_history"][-1]
    assert entry["stage"] == "completed_duplicate"
    assert entry["authorization_state"] == rg.APPROVAL_REVOKED
    assert entry["approval_record"]["status"] == "revoked"


def test_default_off_no_adapter_instantiated_or_called(tmp_path):
    path = _write(tmp_path, _state())
    prov = Provider(_record())
    port = RecordingApplyPort()
    res = integ.run_local_recovery_apply(
        state_path=path,
        now=NOW,
        composition_document=_doc(False),
        approval_provider=prov,
        apply_port=port,
    )
    assert res == {**integ._disabled_result()}
    assert prov.calls == 0 and port.calls == 0
    res2 = integ.run_local_recovery_apply(
        state_path=path, now=NOW, approval_provider=prov, apply_port=port
    )
    assert res2["status"] == "disabled" and prov.calls == 0 and port.calls == 0


def test_missing_or_wrong_adapter_fails_closed(tmp_path):
    rec = _record()
    path = _write(tmp_path, _state(rec))
    port = RecordingApplyPort()
    reg = default_local_registry()
    apply_id = LOCAL_ADAPTER_IDS["apply"]
    del reg[apply_id]
    res = integ.run_local_recovery_apply(
        state_path=path,
        now=NOW,
        composition_document=_doc(True),
        registry=reg,
        approval_provider=Provider(rec),
        apply_port=None,
    )
    assert (
        res["status"] == "quarantined"
        and res["fail_closed"] is True
        and res["error_code"] in ("port_factory_missing", "apply_adapter_missing")
        and port.calls == 0
    )
    reg2 = default_local_registry()
    old = reg2[apply_id]
    reg2[apply_id] = LocalAdapterBinding(
        port="approval", owner_module=old.owner_module, factory=old.factory, local_test_only=True
    )
    res2 = integ.run_local_recovery_apply(
        state_path=path,
        now=NOW,
        composition_document=_doc(True),
        registry=reg2,
        approval_provider=Provider(rec),
        apply_port=port,
    )
    assert res2["status"] == "quarantined" and res2["fail_closed"] is True
    assert (
        res2["error_code"]
        in ("port_adapter_invalid", "port_owner_mismatch", "port_factory_missing")
        and port.calls == 0
    )


def test_atomic_check_and_apply_boundary(tmp_path):
    rec = _record()
    path = _write(tmp_path, _state(rec))
    prov = Provider(rec)
    port = AtomicPort(prov)
    res = integ.run_local_recovery_apply(
        state_path=path,
        now=NOW,
        composition_document=_doc(True),
        approval_provider=prov,
        apply_port=port,
    )
    assert (
        res["status"] == "completed"
        and res["atomic_check_and_apply"] is True
        and res["apply_invoked"] is True
    )
    assert port.atomic_calls == 1 and len(port.receipts) == 1
    # revoked at atomic boundary: recovery + pre-apply valid, atomic recheck rejects -> no effect
    rec2 = _record()
    path2 = tmp_path / "revoked.json"
    integ.persist_state(path2, _state(rec2))
    prov2 = Provider([rec2, _record(), _record(status="revoked")])
    port2 = AtomicPort(prov2, reject=True)
    res2 = integ.run_local_recovery_apply(
        state_path=path2,
        now=NOW,
        composition_document=_doc(True),
        approval_provider=prov2,
        apply_port=port2,
    )
    assert (
        res2["status"] == "quarantined"
        and res2["fail_closed"] is True
        and res2["apply_invoked"] is False
    )
    assert (
        port2.atomic_calls == 1
        and port2.receipts == {}
        and res2["error_code"] == "apply_boundary_rejected"
    )


def test_no_outbox_no_exactly_once_or_production_claims(tmp_path):
    rec = _record()
    path = _write(tmp_path, _state(rec))
    res = integ.run_local_recovery_apply(
        state_path=path,
        now=NOW,
        composition_document=_doc(True),
        approval_provider=Provider(rec),
        apply_port=RecordingApplyPort(),
    )
    assert res["local_test_only"] is True and res["production_claim"] is False
    assert (
        "exactly_once"
        not in json.dumps({k: v for k, v in res.items() if k != "state_path"}).lower()
    )
    persisted = integ.load_state(path)
    assert (
        persisted["kind"] == "Runner1RecoveryLocalStateV1" and persisted["local_test_only"] is True
    )
    assert "outbox" not in json.dumps(persisted).lower()
    assert "cannot be prevented or undone" in rg.TOCTOU_PROTOCOL["revocation_after_apply_started"]
    assert "not claimed" in rg.TOCTOU_PROTOCOL["exactly_once"]
