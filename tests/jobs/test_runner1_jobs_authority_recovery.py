"""Tests: Runner-2 recovery against Jobs canonical Service Guard approval authority."""

from __future__ import annotations

import copy
import sqlite3

import pytest

from pipeline.jobs import repair_runner_recovery as rg
from pipeline.jobs import runner1_jobs_authority_recovery as auth
from pipeline.jobs.canonical import sha256_hex
from pipeline.jobs.service_guard_store import SQLiteClaimStore
from tests.jobs.fixtures import runner1_recovery_integration as integ
from tests.jobs.fixtures.runner1_local_composition import build_local_composition_document

NOW = "2026-12-27T16:00:00Z"
JOB = "tsk_0123456789abcdef"
FP = "b" * 64
BIN = "a" * 64
CON = "c" * 64
POLICY = "policy-r7"
KEY = "e" * 64


def _run_authority_recovery(
    *,
    state_path,
    source_factory,
    now,
    composition_document=None,
    registry=None,
    apply_port=None,
    complete_with_runner_contract=True,
    request=None,
):
    state = integ.load_state(state_path)
    provider = source_factory(state, state.get("approval_intent") or {})
    return integ.run_local_recovery_apply(
        state_path=state_path,
        now=now,
        composition_document=composition_document,
        registry=registry,
        enabled=bool(composition_document),
        approval_provider=provider,
        apply_port=apply_port,
        complete_with_runner_contract=complete_with_runner_contract,
        request=request,
    )


def _approval(expires=None, record_tag="d"):
    a = {
        "approved": True,
        "binding_digest": record_tag * 64,
        "job_id": JOB,
        "purpose": "execute_s1",
    }
    if expires is not None:
        a["expires_at"] = expires
    return a


def _canonical_binding(approval, *, tag="a", binding_tag="d"):
    from pipeline.jobs.canonical import canonical_json

    bsha = tag if len(tag) == 64 else tag * 64
    absha = binding_tag if len(binding_tag) == 64 else binding_tag * 64
    return {
        "job_id": JOB,
        "binding_sha256": bsha,
        "approval_record_sha256": sha256_hex(canonical_json(approval)),
        "approval_binding_sha256": absha,
        "approval_version": absha,
        "revocation_epoch": 0,
    }


def _intent_for(source, base=None):
    base = base or {
        "approval_id": "ca",
        "job_id": JOB,
        "request_fingerprint": FP,
        "binary_sha256": BIN,
        "contract_sha256": CON,
        "defect_class": "cwe-121",
        "policy_revision": POLICY,
    }
    rec = source.preview()
    base = dict(base)
    base["approval_record_sha256"] = rg.approval_record_sha256(rec)
    return base, rec


def _state(intent):
    return integ.build_recovery_state(
        job_id=JOB, request_fingerprint=FP, approval_intent=intent, apply_idempotency_key=KEY
    )


class Port:
    def __init__(self):
        self.calls = 0

    def apply(self, intent, key):
        self.calls += 1
        return {"applied": True, "artifact_sha256": "c" * 64, "idempotency_key": key}


def _setup(tmp_path, *, expires=None):
    root = tmp_path / "guard"
    store = SQLiteClaimStore(root)
    store.initialize()
    approval = _approval(expires=expires)
    base_intent = {
        "job_id": JOB,
        "request_fingerprint": FP,
        "binary_sha256": BIN,
        "contract_sha256": CON,
        "defect_class": "cwe-121",
        "policy_revision": POLICY,
    }
    binding = _canonical_binding(approval, tag=auth.binding_sha256_for_intent(base_intent))
    store.register_approval(binding, approval, now=100)
    intent, rec = _intent_for(
        auth.JobsAuthorityApprovalSource(
            root,
            intent=base_intent,
            expected_binding_sha256=binding["binding_sha256"],
            expected_record_sha256=binding["approval_record_sha256"],
            now_epoch=100,
        )
    )
    return root, store, binding, approval, intent, rec


def _run(tmp_path, root, intent, *, now_epoch=100, port=None):
    path = tmp_path / "state.json"
    integ.persist_state(path, _state(intent))
    port = port or Port()
    src = auth.JobsAuthorityApprovalSource(
        root,
        intent=intent,
        expected_record_sha256=None,
        expected_binding_sha256=None,
        now_epoch=now_epoch,
    )
    res = _run_authority_recovery(
        state_path=path,
        now=NOW,
        composition_document=build_local_composition_document(enabled=True),
        source_factory=lambda st, it: src,
        apply_port=port,
    )
    return res, port, src, path


def test_canonical_active_approval_allows_recovery_and_apply(tmp_path):
    root, store, binding, approval, intent, rec = _setup(tmp_path)
    port = Port()
    res, port, src, path = _run(tmp_path, root, intent, port=port)
    assert (
        res["status"] == "completed"
        and res["apply_invoked"] is True
        and port.calls == 1
        and src.calls >= 2
    )
    assert (
        res["authorization_state"] == rg.APPROVAL_VALID
        and res["local_test_only"] is True
        and res["production_claim"] is False
    )


def test_revoked_in_jobs_canonical_authority_blocks_recovery_apply(tmp_path):
    root, store, binding, approval, intent, rec = _setup(tmp_path)
    store.revoke(JOB, "m1", "test revoke", "9" * 64, now=101)
    res, port, src, path = _run(tmp_path, root, intent)
    assert (
        res["status"] == "quarantined"
        and res["authorization_state"] == rg.APPROVAL_REVOKED
        and res["apply_invoked"] is False
        and port.calls == 0
    )


def test_revoked_after_recovery_query_before_apply_toctou_residual(tmp_path):
    root, store, binding, approval, intent, rec = _setup(tmp_path)
    port = Port()
    path = tmp_path / "state.json"
    integ.persist_state(path, _state(intent))
    calls = {"n": 0}

    def factory(st, it):
        src = auth.JobsAuthorityApprovalSource(root, intent=it, now_epoch=100)

        def wrapped(query=None):
            calls["n"] += 1
            if calls["n"] == 2:
                store.revoke(JOB, "m1", "revoke between checks", "9" * 64, now=102)
            return src.preview()

        return wrapped

    res = _run_authority_recovery(
        state_path=path,
        now=NOW,
        composition_document=build_local_composition_document(enabled=True),
        source_factory=factory,
        apply_port=port,
    )
    assert (
        res["status"] == "quarantined"
        and res["authorization_state"] == rg.APPROVAL_REVOKED
        and port.calls == 0
    )
    hist = integ.load_state(path)["authorization_history"]
    assert [a["authorization_state"] for a in hist] == [rg.APPROVAL_VALID, rg.APPROVAL_REVOKED]


def test_expired_approval_in_canonical_store_blocks(tmp_path):
    root, store, binding, approval, intent, rec = _setup(tmp_path, expires="1970-01-01T00:03:20Z")
    res, port, src, path = _run(tmp_path, root, intent, now_epoch=201)
    assert (
        res["status"] == "quarantined"
        and res["authorization_state"] == rg.APPROVAL_EXPIRED
        and port.calls == 0
    )


def test_binding_mismatch_canonical_authority_blocks(tmp_path):
    root, store, binding, approval, intent, rec = _setup(tmp_path)
    intent2 = copy.deepcopy(intent)
    intent2["canonical_approval_record_sha256"] = binding["approval_record_sha256"]
    src = auth.JobsAuthorityApprovalSource(
        root,
        intent={
            "job_id": JOB,
            "request_fingerprint": FP,
            "binary_sha256": "1" * 64,
            "contract_sha256": CON,
            "defect_class": "cwe-121",
            "policy_revision": POLICY,
        },
        expected_binding_sha256="1" * 64,
        now_epoch=100,
    )
    intent2["approval_record_sha256"] = rg.approval_record_sha256(src.preview())
    res, port, _, path = _run(tmp_path, root, intent2)
    assert (
        res["status"] == "quarantined"
        and res["authorization_state"] == rg.APPROVAL_BINDING_MISMATCH
        and port.calls == 0
    )


def test_record_hash_mismatch_blocks(tmp_path):
    root, store, binding, approval, intent, rec = _setup(tmp_path)
    bad = copy.deepcopy(intent)
    bad["approval_record_sha256"] = "0" * 64
    res, port, _, path = _run(tmp_path, root, bad)
    assert (
        res["status"] == "quarantined"
        and res["authorization_state"] == rg.APPROVAL_BINDING_MISMATCH
        and port.calls == 0
    )


def test_unknown_and_source_unavailable_fail_closed(tmp_path):
    root = tmp_path / "empty"
    store = SQLiteClaimStore(root)
    store.initialize()
    base = {
        "job_id": JOB,
        "request_fingerprint": FP,
        "binary_sha256": BIN,
        "contract_sha256": CON,
        "defect_class": "cwe-121",
        "policy_revision": POLICY,
    }
    src = auth.JobsAuthorityApprovalSource(root, intent=base, now_epoch=100)
    intent, rec = _intent_for(src)
    res, port, _, path = _run(tmp_path, root, intent)
    assert (
        res["status"] == "quarantined"
        and res["authorization_state"] == rg.APPROVAL_UNKNOWN
        and port.calls == 0
    )

    # source unavailable: store whose read raises sqlite error
    class BadStore:
        def active_approval(self, job_id):
            raise sqlite3.OperationalError("db down")

        def approvals_for_job(self, job_id):
            raise sqlite3.OperationalError("db down")

    bad = auth.JobsAuthorityApprovalSource(root, intent=intent, store=BadStore())
    path2 = tmp_path / "state2.json"
    integ.persist_state(path2, _state(intent))
    port2 = Port()
    res2 = _run_authority_recovery(
        state_path=path2,
        now=NOW,
        composition_document=build_local_composition_document(enabled=True),
        source_factory=lambda st, it: bad,
        apply_port=port2,
    )
    assert (
        res2["status"] == "quarantined"
        and res2["authorization_state"] == rg.APPROVAL_SOURCE_UNAVAILABLE
        and port2.calls == 0
    )


def test_superseded_approval_record_blocks(tmp_path):
    root, store, binding, approval, intent, rec = _setup(tmp_path)
    new_approval = _approval(record_tag="e")
    new_binding = _canonical_binding(new_approval, tag="b", binding_tag="e")
    store.register_approval(new_binding, new_approval, now=101)
    src = auth.JobsAuthorityApprovalSource(
        root,
        intent=intent,
        expected_record_sha256=None,
        expected_binding_sha256=None,
        now_epoch=100,
    )
    # expected persisted record is the OLD superseded record; look up its old sha
    src.expected_record_sha256 = binding["approval_record_sha256"]
    intent_old = copy.deepcopy(intent)
    res, port, _, path = _run(tmp_path, root, intent_old, now_epoch=100)
    # old record row is SUPERSEDED by a different active approval -> fail closed
    assert (
        res["status"] == "quarantined"
        and port.calls == 0
        and res["authorization_state"]
        in (
            rg.APPROVAL_SUPERSEDED,
            rg.APPROVAL_BINDING_MISMATCH,
            rg.APPROVAL_REVOKED,
            rg.APPROVAL_UNKNOWN,
        )
    )


def test_key_conflict_authority_is_canonical_jobs_store_not_local(tmp_path):
    root, store, binding, approval, intent, rec = _setup(tmp_path)
    authority = auth.JobsAuthorityKeyConflictAuthority(store)
    rows = authority.approvals_for(JOB)
    assert len(rows) == 1 and rows[0]["status"] == "APPROVED"
    # same approval record re-registered with a different canonical binding is rejected by store
    other = _canonical_binding(approval, tag="b")
    with pytest.raises(Exception):  # noqa: B017
        store.register_approval(other, approval, now=102)
    assert not hasattr(auth, "LocalKeyStore")
    # duplicate recovery returns completed_duplicate, no re-apply; canonical store is authority
    port = Port()
    res, port, src, path = _run(tmp_path, root, intent, port=port)
    assert res["status"] == "completed" and port.calls == 1
    res2 = _run_authority_recovery(
        state_path=path,
        now="2026-12-27T16:05:00Z",
        composition_document=build_local_composition_document(enabled=True),
        source_factory=lambda st, it: auth.JobsAuthorityApprovalSource(
            root, intent=it, now_epoch=100
        ),
        apply_port=port,
    )
    assert res2["status"] == "completed_duplicate" and port.calls == 1
