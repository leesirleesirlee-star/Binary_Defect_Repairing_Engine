"""Tests for SE-00 corpus manifest, split isolation, fit view and custody records."""

from __future__ import annotations

import copy
import hashlib
import json

import pytest

from pipeline.evolve import corpus_manifest as cm

HEX_A = "a" * 64
HEX_B = "b" * 64
HEX_C = "c" * 64
HEX_D = "d" * 64
HEX_E = "e" * 64
HEX_F = "f" * 64
PROTOCOL_SHA = "9" * 64
TS = "2026-12-23T00:00:00+08:00"
EXPIRY = "2026-12-31T23:59:59+08:00"
NOW = "2026-12-24T12:00:00+08:00"


def _provenance(source_ref: str = "fixture://source", source_sha: str = HEX_A) -> dict:
    return {
        "source_kind": "fixture",
        "source_ref": source_ref,
        "source_sha256": source_sha,
    }


def _case(
    case_id: str,
    *,
    family: str = "fit-fam",
    binary: str = HEX_A,
    defect: str = "CWE-121",
    license_name: str = "MIT",
    contract: str = HEX_B,
    input_sha: str = HEX_C,
    source_ref: str = "fixture://source",
    source_sha: str = HEX_A,
    prepared: bool = True,
    supported: bool = True,
    unsupported_reason: str | None = None,
    oracle_version: str = "case-oracle-v1",
) -> dict:
    return {
        "case_id": case_id,
        "binary_family_id": family,
        "binary_sha256": binary,
        "defect_class": defect,
        "license": license_name,
        "contract_sha256": contract,
        "input_sha256": input_sha,
        "provenance": _provenance(source_ref, source_sha),
        "prepared": prepared,
        "supported": supported,
        "unsupported_reason": unsupported_reason,
        "oracle_version": oracle_version,
    }


def _access_entry(
    actor: str = "custodian-se-00",
    action: str = "inspect",
    reason: str = "custody review",
    timestamp: str = TS,
) -> dict:
    return {
        "actor": actor,
        "action": action,
        "reason": reason,
        "timestamp": timestamp,
    }


def _custody_record(
    split: str,
    split_sha256: str,
    *,
    custody_person: str = "custodian-se-00",
    access_log: list | None = None,
    reason: str = "SE-00 custody record",
    timestamp: str = TS,
    expiry: str = EXPIRY,
) -> dict:
    return {
        "split": split,
        "split_sha256": split_sha256,
        "custody_person": custody_person,
        "access_log": [] if access_log is None else access_log,
        "reason": reason,
        "timestamp": timestamp,
        "expiry": expiry,
    }


def _cases_and_splits() -> tuple[list[dict], dict[str, list[str]]]:
    cases = [
        _case("fit-1", family="fit-fam", binary=HEX_A, defect="CWE-121"),
        _case("fit-2", family="fit-fam", binary=HEX_A, defect="CWE-134"),
        _case("val-1", family="val-fam", binary=HEX_B, defect="CWE-121"),
        _case("sealed-1", family="sealed-fam", binary=HEX_C, defect="CWE-134"),
        _case("sealed-2", family="sealed-fam", binary=HEX_C, defect="CWE-134"),
    ]
    splits = {
        "fit": ["fit-1", "fit-2"],
        "validation": ["val-1"],
        "sealed_final_test": ["sealed-1", "sealed-2"],
    }
    return cases, splits


def _custody_for(
    cases: list[dict], splits: dict[str, list[str]], **overrides: object
) -> list[dict]:
    by_id = {case["case_id"]: case for case in cases}
    records = []
    for split in cm.SPLITS:
        split_cases = [by_id[cid] for cid in splits[split]]
        digest = cm.compute_split_sha256(split, split_cases)
        record = _custody_record(split, digest)
        if split in overrides:
            record.update(overrides[split])  # type: ignore[arg-type]
        if split == cm.SEALED_SPLIT and "access_log" not in overrides.get(split, {}):  # type: ignore[union-attr]
            record["access_log"] = [_access_entry(action="freeze", reason="sealed custody freeze")]
        records.append(record)
    return records


def _body(
    *,
    cases: list[dict] | None = None,
    splits: dict[str, list[str]] | None = None,
    custody: list[dict] | None = None,
    protocol_sha: str = PROTOCOL_SHA,
) -> dict:
    if cases is None or splits is None:
        cases, splits = _cases_and_splits()
    if custody is None:
        custody = _custody_for(cases, splits)
    return {
        "schema_version": cm.SCHEMA_VERSION,
        "corpus_id": "se00-corpus-v2",
        "protocol_sha256": protocol_sha,
        "cases": cases,
        "splits": splits,
        "custody": custody,
    }


def _sealed() -> dict:
    return cm.seal_corpus_manifest(_body(), now=NOW)


def _unlock_event(manifest: dict, **overrides: object) -> dict:
    sealed_custody = {record["split"]: record for record in manifest["custody"]}[cm.SEALED_SPLIT]
    event = {
        "schema_version": cm.UNLOCK_EVENT_SCHEMA_VERSION,
        "event_id": "unlock-sealed-1",
        "split": cm.SEALED_SPLIT,
        "split_sha256": manifest["split_sha256"][cm.SEALED_SPLIT],
        "manifest_sha256": manifest["manifest_sha256"],
        "protocol_sha256": manifest["protocol_sha256"],
        "nonce": "a" * 64,
        "custody_person": sealed_custody["custody_person"],
        "access_log": [_access_entry(action="unlock", reason="frozen candidate run")],
        "reason": "frozen candidate/prompt/config run",
        "timestamp": "2026-12-24T00:00:00+08:00",
        "expiry": "2026-12-30T23:59:59+08:00",
    }
    event.update(overrides)  # type: ignore[arg-type]
    return event


def _assert_code(code: str, func, *args, **kwargs) -> None:
    with pytest.raises(cm.CorpusManifestError) as exc:
        func(*args, **kwargs)
    assert exc.value.code == code, str(exc.value)


def test_valid_manifest_seals_hash_bound_and_deterministic() -> None:
    cases, splits = _cases_and_splits()
    body = _body(cases=list(reversed(cases)), splits=splits)
    assert "manifest_sha256" not in body
    manifest = cm.seal_corpus_manifest(body, now=NOW)
    assert "manifest_sha256" not in body
    assert manifest["cases"] == sorted(cases, key=lambda c: c["case_id"])
    assert [case["case_id"] for case in manifest["cases"]] == [
        "fit-1",
        "fit-2",
        "sealed-1",
        "sealed-2",
        "val-1",
    ]
    assert manifest["splits"] == {
        "fit": ["fit-1", "fit-2"],
        "validation": ["val-1"],
        "sealed_final_test": ["sealed-1", "sealed-2"],
    }
    by_id = {case["case_id"]: case for case in manifest["cases"]}
    for split in cm.SPLITS:
        expected = cm.compute_split_sha256(split, [by_id[cid] for cid in manifest["splits"][split]])
        assert manifest["split_sha256"][split] == expected
    assert manifest["manifest_sha256"] == cm.compute_manifest_sha256(manifest)
    # Manual domain-separated hash check.
    body_for_hash = copy.deepcopy(manifest)
    body_for_hash.pop("manifest_sha256")
    manual = hashlib.sha256(
        (
            "EvolutionCorpusManifestV2\n"
            + json.dumps(
                body_for_hash,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            )
        ).encode("utf-8")
    ).hexdigest()
    assert manifest["manifest_sha256"] == manual
    assert cm.seal_corpus_manifest(manifest, now=NOW) == manifest
    assert cm.validate_corpus_manifest(manifest, now=NOW) == manifest
    assert [record["split"] for record in manifest["custody"]] == list(cm.SPLITS)


def test_case_fields_provenance_and_support_status_fail_closed() -> None:
    cases, splits = _cases_and_splits()
    bad = copy.deepcopy(cases)
    del bad[0]["license"]
    _assert_code("invalid_case", cm.seal_corpus_manifest, _body(cases=bad, splits=splits), now=NOW)

    bad = copy.deepcopy(cases)
    bad[0]["extra"] = "x"
    _assert_code("invalid_case", cm.seal_corpus_manifest, _body(cases=bad, splits=splits), now=NOW)

    bad = copy.deepcopy(cases)
    bad[0]["case_id"] = "bad id"
    _assert_code(
        "invalid_case",
        cm.seal_corpus_manifest,
        _body(cases=bad, splits=splits, custody=[]),
        now=NOW,
    )

    bad = copy.deepcopy(cases)
    bad[0]["binary_sha256"] = "XYZ"
    _assert_code("invalid_case", cm.seal_corpus_manifest, _body(cases=bad, splits=splits), now=NOW)

    bad = copy.deepcopy(cases)
    bad[0]["license"] = "  "
    _assert_code("invalid_case", cm.seal_corpus_manifest, _body(cases=bad, splits=splits), now=NOW)

    bad = copy.deepcopy(cases)
    bad[0]["provenance"] = {"source_kind": "fixture", "source_ref": "x"}
    _assert_code(
        "invalid_provenance", cm.seal_corpus_manifest, _body(cases=bad, splits=splits), now=NOW
    )

    bad = copy.deepcopy(cases)
    bad[0]["provenance"]["source_sha256"] = "not-hex"
    _assert_code(
        "invalid_provenance", cm.seal_corpus_manifest, _body(cases=bad, splits=splits), now=NOW
    )

    bad = copy.deepcopy(cases)
    bad[0]["provenance"]["extra"] = "x"
    _assert_code(
        "invalid_provenance", cm.seal_corpus_manifest, _body(cases=bad, splits=splits), now=NOW
    )

    bad = copy.deepcopy(cases)
    bad[0]["unsupported_reason"] = "should not be here"
    _assert_code(
        "invalid_support_status", cm.seal_corpus_manifest, _body(cases=bad, splits=splits), now=NOW
    )

    bad = copy.deepcopy(cases)
    bad[0]["supported"] = False
    bad[0]["unsupported_reason"] = None
    _assert_code(
        "invalid_support_status", cm.seal_corpus_manifest, _body(cases=bad, splits=splits), now=NOW
    )

    bad = copy.deepcopy(cases)
    bad[0]["prepared"] = False
    _assert_code(
        "invalid_support_status", cm.seal_corpus_manifest, _body(cases=bad, splits=splits), now=NOW
    )

    bad = copy.deepcopy(cases)
    bad[0]["supported"] = "yes"
    _assert_code(
        "invalid_support_status", cm.seal_corpus_manifest, _body(cases=bad, splits=splits), now=NOW
    )

    bad = copy.deepcopy(cases)
    bad[0]["unsupported_reason"] = None
    bad[0]["prepared"] = True
    bad[0]["supported"] = False
    _assert_code(
        "invalid_support_status", cm.seal_corpus_manifest, _body(cases=bad, splits=splits), now=NOW
    )

    bad = copy.deepcopy(cases)
    bad.append(copy.deepcopy(bad[0]))
    _assert_code(
        "duplicate_case_id", cm.seal_corpus_manifest, _body(cases=bad, splits=splits), now=NOW
    )

    # Same binary SHA cannot be assigned to two different families.
    bad = copy.deepcopy(cases)
    bad[1]["binary_family_id"] = "other-family"
    _assert_code(
        "binary_family_mismatch", cm.seal_corpus_manifest, _body(cases=bad, splits=splits), now=NOW
    )

    # Unsupported with a non-empty reason is valid.
    ok = copy.deepcopy(cases)
    ok[0]["supported"] = False
    ok[0]["unsupported_reason"] = "not in declared envelope"
    assert (
        cm.seal_corpus_manifest(_body(cases=ok, splits=splits), now=NOW)["cases"][0]["supported"]
        is False
    )


def test_split_overlap_assignment_and_empty_splits_fail_closed() -> None:
    cases, splits = _cases_and_splits()
    bad = copy.deepcopy(splits)
    bad["validation"] = ["fit-1", "val-1"]
    _assert_code(
        "split_overlap",
        cm.seal_corpus_manifest,
        _body(cases=cases, splits=bad, custody=[]),
        now=NOW,
    )

    bad = copy.deepcopy(splits)
    bad["sealed_final_test"] = ["fit-2", "sealed-1", "sealed-2"]
    _assert_code(
        "split_overlap",
        cm.seal_corpus_manifest,
        _body(cases=cases, splits=bad, custody=[]),
        now=NOW,
    )

    bad = copy.deepcopy(splits)
    bad["sealed_final_test"] = ["val-1", "sealed-1", "sealed-2"]
    _assert_code(
        "split_overlap",
        cm.seal_corpus_manifest,
        _body(cases=cases, splits=bad, custody=[]),
        now=NOW,
    )

    bad = copy.deepcopy(splits)
    bad["fit"] = ["fit-1", "fit-1", "fit-2"]
    _assert_code(
        "duplicate_split_assignment",
        cm.seal_corpus_manifest,
        _body(cases=cases, splits=bad, custody=[]),
        now=NOW,
    )

    bad = copy.deepcopy(splits)
    bad["fit"] = ["fit-1", "fit-2", "ghost"]
    _assert_code(
        "unknown_case_reference",
        cm.seal_corpus_manifest,
        _body(cases=cases, splits=bad, custody=[]),
        now=NOW,
    )

    bad = copy.deepcopy(splits)
    bad["fit"] = ["fit-1"]
    _assert_code(
        "unassigned_case",
        cm.seal_corpus_manifest,
        _body(cases=cases, splits=bad, custody=[]),
        now=NOW,
    )

    for split in cm.SPLITS:
        bad = copy.deepcopy(splits)
        bad[split] = []
        _assert_code(
            "invalid_splits",
            cm.seal_corpus_manifest,
            _body(cases=cases, splits=bad, custody=[]),
            now=NOW,
        )

    bad = copy.deepcopy(splits)
    bad["extra"] = ["fit-1"]
    _assert_code(
        "invalid_splits",
        cm.seal_corpus_manifest,
        _body(cases=cases, splits=bad, custody=[]),
        now=NOW,
    )


def test_binary_and_family_leakage_across_sealed_boundary_fails_closed() -> None:
    cases, splits = _cases_and_splits()

    # Same binary SHA + family in fit and sealed -> binary leakage.
    leaked = copy.deepcopy(cases)
    leaked[3]["binary_sha256"] = HEX_A
    leaked[3]["binary_family_id"] = "fit-fam"
    leaked[4]["binary_sha256"] = HEX_A
    leaked[4]["binary_family_id"] = "fit-fam"
    _assert_code(
        "binary_split_leakage",
        cm.seal_corpus_manifest,
        _body(cases=leaked, splits=splits, custody=[]),
        now=NOW,
    )

    # Same binary family in fit and sealed -> family leakage.
    leaked = copy.deepcopy(cases)
    leaked[3]["binary_family_id"] = "fit-fam"
    leaked[4]["binary_family_id"] = "fit-fam"
    _assert_code(
        "family_split_leakage",
        cm.seal_corpus_manifest,
        _body(cases=leaked, splits=splits, custody=[]),
        now=NOW,
    )

    # Same binary SHA in validation and sealed -> binary leakage.
    leaked = copy.deepcopy(cases)
    leaked[3]["binary_sha256"] = HEX_B
    leaked[3]["binary_family_id"] = "val-fam"
    leaked[4]["binary_sha256"] = HEX_B
    leaked[4]["binary_family_id"] = "val-fam"
    _assert_code(
        "binary_split_leakage",
        cm.seal_corpus_manifest,
        _body(cases=leaked, splits=splits, custody=[]),
        now=NOW,
    )

    # Same family in validation and sealed -> family leakage.
    leaked = copy.deepcopy(cases)
    leaked[3]["binary_family_id"] = "val-fam"
    leaked[4]["binary_family_id"] = "val-fam"
    _assert_code(
        "family_split_leakage",
        cm.seal_corpus_manifest,
        _body(cases=leaked, splits=splits, custody=[]),
        now=NOW,
    )

    # Fit and validation are isolated too: same binary -> binary leakage.
    shared = copy.deepcopy(cases)
    shared[2]["binary_sha256"] = HEX_A
    shared[2]["binary_family_id"] = "fit-fam"
    _assert_code(
        "binary_split_leakage",
        cm.seal_corpus_manifest,
        _body(cases=shared, splits=splits, custody=_custody_for(shared, splits)),
        now=NOW,
    )
    # Same family only (distinct binary) across fit/validation -> family leakage.
    shared = copy.deepcopy(cases)
    shared[2]["binary_family_id"] = "fit-fam"
    _assert_code(
        "family_split_leakage",
        cm.seal_corpus_manifest,
        _body(cases=shared, splits=splits, custody=_custody_for(shared, splits)),
        now=NOW,
    )
    sealed = cm.seal_corpus_manifest(_body(), now=NOW)
    assert sealed["split_sha256"][cm.SEALED_SPLIT]
    assert (
        cm.validate_corpus_manifest(sealed, now=NOW)["manifest_sha256"] == sealed["manifest_sha256"]
    )


def test_custody_records_validate_person_access_reason_timestamp_expiry() -> None:
    manifest = _sealed()
    assert len(manifest["custody"]) == 3
    assert [r["split"] for r in manifest["custody"]] == list(cm.SPLITS)

    cases, splits = _cases_and_splits()
    # Missing custody split.
    custody = _custody_for(cases, splits)
    _assert_code(
        "invalid_custody",
        cm.seal_corpus_manifest,
        _body(cases=cases, splits=splits, custody=custody[:2]),
        now=NOW,
    )

    # Duplicate custody split.
    custody = _custody_for(cases, splits)
    custody[1]["split"] = "fit"
    _assert_code(
        "duplicate_custody",
        cm.seal_corpus_manifest,
        _body(cases=cases, splits=splits, custody=custody),
        now=NOW,
    )

    # Wrong split hash in custody.
    custody = _custody_for(cases, splits)
    custody[0]["split_sha256"] = "0" * 64
    _assert_code(
        "split_hash_mismatch",
        cm.seal_corpus_manifest,
        _body(cases=cases, splits=splits, custody=custody),
        now=NOW,
    )

    # Bad person / reason / access log / timestamps / expiry.
    for override, code in (
        ({"custody_person": ""}, "invalid_custody"),
        ({"reason": " "}, "invalid_custody"),
        ({"access_log": "not-a-list"}, "invalid_access_log"),
        ({"access_log": [{"actor": "a", "action": "b", "reason": "c"}]}, "invalid_access_log"),
        (
            {"access_log": [{"actor": "", "action": "b", "reason": "c", "timestamp": TS}]},
            "invalid_access_log",
        ),
        (
            {
                "access_log": [
                    {"actor": "a", "action": "b", "reason": "c", "timestamp": "not-a-date"}
                ]
            },
            "invalid_access_log",
        ),
        ({"timestamp": "2026-12-23T00:00:00"}, "invalid_timestamp"),
        ({"expiry": "not-a-date"}, "invalid_expiry"),
        ({"timestamp": EXPIRY, "expiry": TS}, "invalid_expiry"),
    ):
        custody = _custody_for(cases, splits, fit=override)
        _assert_code(
            code,
            cm.seal_corpus_manifest,
            _body(cases=cases, splits=splits, custody=custody),
            now=NOW,
        )

    # Valid custody access entry works.
    custody = _custody_for(cases, splits, fit={"access_log": [_access_entry()]})
    sealed = cm.seal_corpus_manifest(_body(cases=cases, splits=splits, custody=custody), now=NOW)
    assert sealed["custody"][0]["access_log"] == [_access_entry()]


def test_sealed_custody_requires_non_empty_access_log() -> None:
    manifest = _sealed()
    by_split = {record["split"]: record for record in manifest["custody"]}
    assert by_split[cm.SEALED_SPLIT]["access_log"]
    assert by_split["fit"]["access_log"] == []
    assert by_split["validation"]["access_log"] == []

    cases, splits = _cases_and_splits()
    custody = _custody_for(cases, splits, sealed_final_test={"access_log": []})
    _assert_code(
        "invalid_access_log",
        cm.seal_corpus_manifest,
        _body(cases=cases, splits=splits, custody=custody),
        now=NOW,
    )


def test_manifest_and_split_hashes_detect_tampering() -> None:
    manifest = _sealed()
    tampered = copy.deepcopy(manifest)
    tampered["cases"][0]["license"] = "changed-license"
    _assert_code("split_hash_mismatch", cm.validate_corpus_manifest, tampered, now=NOW)

    tampered = copy.deepcopy(manifest)
    tampered["split_sha256"]["fit"] = "0" * 64
    _assert_code("split_hash_mismatch", cm.validate_corpus_manifest, tampered, now=NOW)

    tampered = copy.deepcopy(manifest)
    tampered["manifest_sha256"] = "0" * 64
    _assert_code("manifest_hash_mismatch", cm.validate_corpus_manifest, tampered, now=NOW)

    tampered = copy.deepcopy(manifest)
    tampered["custody"][0]["reason"] = "changed custody reason"
    _assert_code("manifest_hash_mismatch", cm.validate_corpus_manifest, tampered, now=NOW)

    tampered = copy.deepcopy(manifest)
    tampered["protocol_sha256"] = "8" * 64
    _assert_code("manifest_hash_mismatch", cm.validate_corpus_manifest, tampered, now=NOW)

    tampered = copy.deepcopy(manifest)
    tampered["schema_version"] = "OtherV9"
    _assert_code("invalid_schema", cm.validate_corpus_manifest, tampered, now=NOW)

    tampered = copy.deepcopy(manifest)
    tampered["manifest_sha256"] = "not-hex"
    _assert_code("invalid_manifest_hash", cm.validate_corpus_manifest, tampered, now=NOW)

    # Re-sealing with a wrong precomputed hash fails closed.
    body = _body()
    with pytest.raises(cm.CorpusManifestError) as exc:
        cm.seal_corpus_manifest({**body, "manifest_sha256": "0" * 64}, now=NOW)
    assert exc.value.code == "manifest_hash_mismatch"
    with pytest.raises(cm.CorpusManifestError) as exc:
        cm.seal_corpus_manifest({**body, "split_sha256": {s: "0" * 64 for s in cm.SPLITS}}, now=NOW)
    assert exc.value.code == "split_hash_mismatch"


def test_unlock_event_requires_binding_now_state_and_consumes_once() -> None:
    manifest = _sealed()
    event = _unlock_event(manifest)
    now = "2026-12-24T12:00:00+08:00"
    state = cm.UnlockConsumptionState()
    assert cm.validate_unlock_event(manifest, event, now=now, state=state) == event
    assert state.used_event_ids == ("unlock-sealed-1",)
    assert state.used_nonces == ("a" * 64,)
    assert state.records[0]["manifest_sha256"] == manifest["manifest_sha256"]
    assert state.records[0]["protocol_sha256"] == manifest["protocol_sha256"]
    assert state.records[0]["consumed_at"] == "2026-12-24T04:00:00Z"

    # Same event cannot be validated/consumed again in the same state.
    _assert_code(
        "unlock_event_replayed",
        cm.validate_unlock_event,
        manifest,
        event,
        now=now,
        state=state,
    )
    # A fresh event id with the same nonce is also a replay.
    _assert_code(
        "unlock_nonce_replayed",
        cm.validate_unlock_event,
        manifest,
        _unlock_event(manifest, event_id="unlock-sealed-2"),
        now=now,
        state=state,
    )
    # A fresh nonce with the same event id is a replay.
    _assert_code(
        "unlock_event_replayed",
        cm.validate_unlock_event,
        manifest,
        _unlock_event(manifest, nonce="b" * 64),
        now=now,
        state=state,
    )
    # A second distinct unlock event for the same sealed manifest/split is rejected.
    _assert_code(
        "sealed_already_unlocked",
        cm.validate_unlock_event,
        manifest,
        _unlock_event(manifest, event_id="unlock-sealed-2", nonce="b" * 64),
        now=now,
        state=state,
    )

    # Consumed state survives serialization; replay still fails after reload.
    reloaded = cm.UnlockConsumptionState.from_dict(state.to_dict())
    assert reloaded.used_event_ids == state.used_event_ids
    assert reloaded.used_nonces == state.used_nonces
    assert reloaded.records == state.records
    _assert_code(
        "unlock_event_replayed",
        cm.validate_unlock_event,
        manifest,
        event,
        now=now,
        state=reloaded,
    )

    # Empty list is a no-op; a single list entry consumes through the state.
    assert cm.validate_unlock_events(manifest, [], now=NOW) == []
    state2 = cm.UnlockConsumptionState()
    assert cm.validate_unlock_events(manifest, [event], now=now, state=state2) == [event]
    _assert_code(
        "unlock_event_replayed",
        cm.validate_unlock_events,
        manifest,
        [event],
        now=now,
        state=state2,
    )
    _assert_code(
        "duplicate_unlock",
        cm.validate_unlock_events,
        manifest,
        [event, _unlock_event(manifest, event_id="unlock-sealed-2", nonce="b" * 64)],
        now=now,
        state=cm.UnlockConsumptionState(),
    )

    # Missing obvious time/state safeguards fail closed rather than validating statelessly.
    _assert_code(
        "explicit_now_required",
        cm.validate_unlock_event,
        manifest,
        event,
        state=cm.UnlockConsumptionState(),
    )
    _assert_code("unlock_state_required", cm.validate_unlock_event, manifest, event, now=now)
    _assert_code(
        "explicit_now_required",
        cm.validate_unlock_events,
        manifest,
        [event],
        state=cm.UnlockConsumptionState(),
    )
    _assert_code("unlock_state_required", cm.validate_unlock_events, manifest, [event], now=now)


def test_unlock_event_legacy_and_binding_mismatches_fail_closed() -> None:
    manifest = _sealed()
    event = _unlock_event(manifest)
    now = "2026-12-24T12:00:00+08:00"
    legacy = {
        k: v
        for k, v in event.items()
        if k not in ("schema_version", "manifest_sha256", "protocol_sha256", "nonce")
    }
    _assert_code(
        "legacy_unlock_event_missing_binding",
        cm.validate_unlock_event,
        manifest,
        legacy,
        now=now,
        state=cm.UnlockConsumptionState(),
    )
    _assert_code(
        "manifest_binding_mismatch",
        cm.validate_unlock_event,
        manifest,
        _unlock_event(manifest, manifest_sha256="f" * 64),
        now=now,
        state=cm.UnlockConsumptionState(),
    )
    _assert_code(
        "protocol_binding_mismatch",
        cm.validate_unlock_event,
        manifest,
        _unlock_event(manifest, protocol_sha256="e" * 64),
        now=now,
        state=cm.UnlockConsumptionState(),
    )

    # Changing a fit-only record keeps the same sealed split/custody but changes manifest_sha256.
    cases, splits = _cases_and_splits()
    for case in cases:
        if case["case_id"] in splits["fit"]:
            case["provenance"]["source_ref"] = "fixture://changed-fit"
            break
    changed = cm.seal_corpus_manifest(_body(cases=cases, splits=splits), now=NOW)
    assert changed["manifest_sha256"] != manifest["manifest_sha256"]
    assert changed["split_sha256"][cm.SEALED_SPLIT] == manifest["split_sha256"][cm.SEALED_SPLIT]
    assert changed["protocol_sha256"] == manifest["protocol_sha256"]
    _assert_code(
        "manifest_binding_mismatch",
        cm.validate_unlock_event,
        changed,
        event,
        now=now,
        state=cm.UnlockConsumptionState(),
    )
    # Once unlocked, even a correctly rebound event for a changed manifest
    # targeting the same sealed split/custody is rejected (one-time seal unlock).
    consumed_state = cm.UnlockConsumptionState()
    cm.validate_unlock_event(manifest, event, now=now, state=consumed_state)
    changed_event = _unlock_event(changed, event_id="unlock-sealed-2", nonce="c" * 64)
    _assert_code(
        "sealed_already_unlocked",
        cm.validate_unlock_event,
        changed,
        changed_event,
        now=now,
        state=consumed_state,
    )

    # A fresh consumption state (e.g. a new process that never consumed the
    # manifest) can consume a correctly rebound event; replay then fails.
    changed_state = cm.UnlockConsumptionState()
    assert (
        cm.validate_unlock_event(changed, changed_event, now=now, state=changed_state)
        == changed_event
    )
    _assert_code(
        "unlock_event_replayed",
        cm.validate_unlock_event,
        changed,
        changed_event,
        now=now,
        state=changed_state,
    )


def test_unlock_event_window_and_field_validation_fail_closed() -> None:
    manifest = _sealed()
    event = _unlock_event(manifest)
    now = "2026-12-24T12:00:00+08:00"
    for code, candidate in (
        ("unlock_split_forbidden", _unlock_event(manifest, split="fit")),
        ("split_hash_mismatch", _unlock_event(manifest, split_sha256="0" * 64)),
        ("unlock_custody_mismatch", _unlock_event(manifest, custody_person="someone-else")),
        ("invalid_access_log", _unlock_event(manifest, access_log=[])),
        ("invalid_unlock_event", {k: v for k, v in event.items() if k != "reason"}),
        ("invalid_unlock_event", {**event, "extra": "x"}),
        ("invalid_unlock_event", _unlock_event(manifest, event_id="bad id")),
        ("invalid_unlock_event", _unlock_event(manifest, nonce="abc")),
        (
            "invalid_unlock_event",
            _unlock_event(manifest, schema_version="EvolutionCorpusUnlockEventV1"),
        ),
        ("invalid_timestamp", _unlock_event(manifest, timestamp="2026-12-24T00:00:00")),
        ("invalid_expiry", _unlock_event(manifest, expiry="2026-12-24T00:00:00+08:00")),
        ("unlock_before_custody", _unlock_event(manifest, timestamp="2026-12-22T00:00:00+08:00")),
        (
            "unlock_after_custody_expiry",
            _unlock_event(
                manifest,
                timestamp="2027-01-01T00:00:00+08:00",
                expiry="2027-01-02T00:00:00+08:00",
            ),
        ),
        (
            "unlock_expiry_exceeds_custody",
            _unlock_event(manifest, expiry="2027-01-02T00:00:00+08:00"),
        ),
    ):
        _assert_code(
            code,
            cm.validate_unlock_event,
            manifest,
            candidate,
            now=now,
            state=cm.UnlockConsumptionState(),
        )
    _assert_code(
        "unlock_not_yet_valid",
        cm.validate_unlock_event,
        manifest,
        event,
        now="2026-12-23T12:00:00+08:00",
        state=cm.UnlockConsumptionState(),
    )
    _assert_code(
        "unlock_expired",
        cm.validate_unlock_event,
        manifest,
        event,
        now="2026-12-30T23:59:59+08:00",
        state=cm.UnlockConsumptionState(),
    )
    _assert_code(
        "custody_not_yet_valid",
        cm.validate_corpus_manifest,
        manifest,
        now="2026-12-22T23:59:59+08:00",
    )
    _assert_code(
        "custody_expired",
        cm.validate_corpus_manifest,
        manifest,
        now="2026-12-31T23:59:59+08:00",
    )


def test_fit_only_view_cannot_expose_validation_or_sealed_facts() -> None:
    cases = [
        _case(
            "fit-case-1",
            family="fit-fam",
            binary=HEX_A,
            defect="CWE-121",
            license_name="FIT-LICENSE",
            contract="1" * 64,
            input_sha="2" * 64,
            source_ref="fit-source",
            source_sha=HEX_A,
            oracle_version="fit-oracle-v1",
        ),
        _case(
            "VAL-SECRET-CASE",
            family="VAL-SECRET-FAMILY",
            binary=HEX_B,
            defect="CWE-134",
            license_name="VAL-SECRET-LICENSE",
            contract=HEX_B,
            input_sha=HEX_B,
            source_ref="VAL-SECRET-SOURCE",
            source_sha=HEX_B,
            oracle_version="VAL-SECRET-ORACLE",
        ),
        _case(
            "SEALED-SECRET-CASE",
            family="SEALED-SECRET-FAMILY",
            binary=HEX_C,
            defect="CWE-134",
            license_name="SEALED-SECRET-LICENSE",
            contract=HEX_C,
            input_sha=HEX_C,
            source_ref="SEALED-SECRET-SOURCE",
            source_sha=HEX_C,
            oracle_version="SEALED-SECRET-ORACLE",
        ),
    ]
    splits = {
        "fit": ["fit-case-1"],
        "validation": ["VAL-SECRET-CASE"],
        "sealed_final_test": ["SEALED-SECRET-CASE"],
    }
    custody = _custody_for(
        cases,
        splits,
        validation={
            "custody_person": "VAL-SECRET-CUSTODIAN",
            "reason": "VAL-SECRET-CUSTODY-REASON",
            "access_log": [_access_entry(actor="VAL-SECRET-ACTOR")],
        },
        sealed_final_test={
            "custody_person": "SEALED-SECRET-CUSTODIAN",
            "reason": "SEALED-SECRET-CUSTODY-REASON",
            "access_log": [_access_entry(actor="SEALED-SECRET-ACTOR")],
        },
    )
    manifest = cm.seal_corpus_manifest(_body(cases=cases, splits=splits, custody=custody), now=NOW)
    event = _unlock_event(
        manifest,
        custody_person="SEALED-SECRET-CUSTODIAN",
        reason="SEALED-UNLOCK-REASON",
        access_log=[_access_entry(actor="SEALED-UNLOCK-ACTOR")],
    )
    cm.validate_unlock_event(
        manifest,
        event,
        now="2026-12-24T12:00:00+08:00",
        state=cm.UnlockConsumptionState(),
    )
    view = cm.build_fit_only_view(manifest, now=NOW)
    assert view["schema_version"] == cm.FIT_VIEW_SCHEMA_VERSION
    assert view["split"] == "fit"
    assert view["case_count"] == 1
    assert [case["case_id"] for case in view["cases"]] == ["fit-case-1"]
    assert view["cases"][0]["license"] == "FIT-LICENSE"
    assert set(view) == {
        "schema_version",
        "split",
        "corpus_id",
        "manifest_sha256",
        "protocol_sha256",
        "case_count",
        "cases",
    }
    rendered = json.dumps(view, sort_keys=True)
    for sentinel in (
        "VAL-SECRET",
        "SEALED-SECRET",
        "SEALED-UNLOCK",
        "VAL-SECRET-CUSTODIAN",
        "SEALED-SECRET-CUSTODIAN",
        "VAL-SECRET-ACTOR",
        "SEALED-SECRET-ACTOR",
        "VAL-SECRET-CUSTODY-REASON",
        "SEALED-SECRET-CUSTODY-REASON",
        HEX_B,
        HEX_C,
    ):
        assert sentinel not in rendered
    assert "fit-fam" in rendered
    # Fit view is a projection; mutating it cannot mutate the sealed manifest.
    fit_case = next(case for case in manifest["cases"] if case["case_id"] == "fit-case-1")
    view["cases"][0]["license"] = "mutated"
    assert fit_case["license"] == "FIT-LICENSE"

    # Fit/validation sharing is rejected rather than projected, so validation
    # facts never reach a fit view.
    shared_cases = copy.deepcopy(cases)
    shared_cases[1]["binary_family_id"] = "fit-fam"
    shared_cases[1]["binary_sha256"] = HEX_A
    _assert_code(
        "binary_split_leakage",
        cm.seal_corpus_manifest,
        _body(cases=shared_cases, splits=splits, custody=_custody_for(shared_cases, splits)),
        now=NOW,
    )
    assert "VAL-SECRET" not in rendered
    assert "SEALED-SECRET" not in rendered
    assert "SEALED-SECRET-FAMILY" not in rendered

    # A tampered manifest fails before any view is projected.
    tampered = copy.deepcopy(manifest)
    tampered["cases"][2]["license"] = "changed"
    _assert_code("split_hash_mismatch", cm.build_fit_only_view, tampered, now=NOW)


def test_corpus_scale_facts_and_protocol_binding_format() -> None:
    manifest = _sealed()
    facts = cm.corpus_scale_facts(manifest, now=NOW)
    assert facts["total_cases"] == 5
    assert facts["splits"]["fit"]["case_count"] == 2
    assert facts["splits"]["fit"]["distinct_binary_sha256_count"] == 1
    assert facts["splits"]["fit"]["binary_families"] == ["fit-fam"]
    assert facts["splits"]["fit"]["defect_classes"] == ["CWE-121", "CWE-134"]
    assert facts["splits"]["validation"]["case_count"] == 1
    assert facts["splits"]["sealed_final_test"]["case_count"] == 2
    assert facts["splits"]["sealed_final_test"]["binary_families"] == ["sealed-fam"]
    assert facts["splits"]["sealed_final_test"]["distinct_binary_sha256_count"] == 1
    for bad_protocol in ("not-hex", "A" * 64, "a" * 63):
        _assert_code(
            "invalid_protocol_sha256",
            cm.seal_corpus_manifest,
            _body(cases=None, splits=None, custody=None, protocol_sha=bad_protocol),
            now=NOW,
        )


def test_manifest_top_level_keys_and_metadata_fail_closed() -> None:
    manifest = _sealed()
    for missing in ("schema_version", "corpus_id", "protocol_sha256", "cases", "splits", "custody"):
        tampered = copy.deepcopy(manifest)
        del tampered[missing]
        _assert_code("invalid_manifest", cm.validate_corpus_manifest, tampered, now=NOW)
    tampered = copy.deepcopy(manifest)
    tampered["extra"] = "x"
    _assert_code("invalid_manifest", cm.validate_corpus_manifest, tampered, now=NOW)
    tampered = copy.deepcopy(manifest)
    tampered["corpus_id"] = "bad id"
    _assert_code("invalid_corpus_id", cm.validate_corpus_manifest, tampered, now=NOW)
    tampered = copy.deepcopy(manifest)
    tampered["protocol_sha256"] = "not-hex"
    _assert_code("invalid_protocol_sha256", cm.validate_corpus_manifest, tampered, now=NOW)
    tampered = copy.deepcopy(manifest)
    tampered["custody"] = "not-a-list"
    _assert_code("invalid_custody", cm.validate_corpus_manifest, tampered, now=NOW)
    body = _body()
    del body["custody"]
    _assert_code("invalid_manifest", cm.seal_corpus_manifest, body, now=NOW)
    body = _body()
    body["extra"] = "x"
    _assert_code("invalid_manifest", cm.seal_corpus_manifest, body, now=NOW)


def test_validate_view_scale_and_seal_require_explicit_now_and_reject_expired_custody() -> None:
    manifest = _sealed()
    for func in (
        cm.validate_corpus_manifest,
        cm.build_fit_only_view,
        cm.corpus_scale_facts,
    ):
        _assert_code("explicit_now_required", func, manifest)
        _assert_code("explicit_now_required", func, manifest, now=None)
        _assert_code("invalid_now", func, manifest, now="not-a-date")
    _assert_code("explicit_now_required", cm.seal_corpus_manifest, _body())
    _assert_code("explicit_now_required", cm.seal_corpus_manifest, _body(), now=None)
    # Custody window is [timestamp, expiry); expired or not-yet-valid fails closed.
    _assert_code("custody_expired", cm.validate_corpus_manifest, manifest, now=EXPIRY)
    _assert_code("custody_expired", cm.build_fit_only_view, manifest, now=EXPIRY)
    _assert_code("custody_expired", cm.corpus_scale_facts, manifest, now=EXPIRY)
    _assert_code("custody_expired", cm.seal_corpus_manifest, manifest, now=EXPIRY)
    _assert_code(
        "custody_not_yet_valid",
        cm.validate_corpus_manifest,
        manifest,
        now="2026-12-22T23:59:59+08:00",
    )
    assert (
        cm.validate_corpus_manifest(manifest, now=NOW)["manifest_sha256"]
        == manifest["manifest_sha256"]
    )
    # Sealing also enforces explicit now and rejects a body expired at that now.
    cases, splits = _cases_and_splits()
    custody = _custody_for(cases, splits, fit={"expiry": "2026-12-23T12:00:00+08:00"})
    _assert_code(
        "custody_expired",
        cm.seal_corpus_manifest,
        _body(cases=cases, splits=splits, custody=custody),
        now=NOW,
    )


def test_custody_access_log_timestamps_must_be_within_custody_window() -> None:
    cases, splits = _cases_and_splits()
    for bad_ts in (
        "2026-12-22T23:59:59+08:00",
        EXPIRY,
        "2027-01-01T00:00:00+08:00",
    ):
        custody = _custody_for(cases, splits, fit={"access_log": [_access_entry(timestamp=bad_ts)]})
        _assert_code(
            "access_log_timestamp_outside_window",
            cm.seal_corpus_manifest,
            _body(cases=cases, splits=splits, custody=custody),
            now=NOW,
        )
    for good_ts in (TS, "2026-12-24T12:00:00+08:00"):
        custody = _custody_for(
            cases, splits, fit={"access_log": [_access_entry(timestamp=good_ts)]}
        )
        sealed = cm.seal_corpus_manifest(
            _body(cases=cases, splits=splits, custody=custody), now=NOW
        )
        assert sealed["custody"][0]["access_log"][0]["timestamp"] == good_ts


def test_json_round_trip_and_empty_unlock_events_time_behavior() -> None:
    manifest = _sealed()
    now = "2026-12-24T12:00:00+08:00"
    event = _unlock_event(manifest)
    manifest_round_trip = json.loads(json.dumps(manifest))
    assert cm.validate_corpus_manifest(manifest_round_trip, now=now) == manifest
    state = cm.UnlockConsumptionState()
    event_round_trip = json.loads(json.dumps(event))
    assert (
        cm.validate_unlock_event(manifest_round_trip, event_round_trip, now=now, state=state)
        == event
    )
    state_round_trip = cm.UnlockConsumptionState.from_dict(json.loads(json.dumps(state.to_dict())))
    assert state_round_trip.to_dict() == state.to_dict()
    assert state_round_trip.used_event_ids == state.used_event_ids
    assert state_round_trip.used_nonces == state.used_nonces
    assert state_round_trip.records == state.records
    _assert_code(
        "unlock_event_replayed",
        cm.validate_unlock_event,
        manifest_round_trip,
        event_round_trip,
        now=now,
        state=state_round_trip,
    )
    # Empty unlock list still requires explicit now, validates custody at that
    # now, consumes nothing and does not require state.
    _assert_code("explicit_now_required", cm.validate_unlock_events, manifest, [])
    _assert_code("invalid_now", cm.validate_unlock_events, manifest, [], now="not-a-date")
    _assert_code("custody_expired", cm.validate_unlock_events, manifest, [], now=EXPIRY)
    fresh_state = cm.UnlockConsumptionState()
    assert cm.validate_unlock_events(manifest, [], now=now, state=fresh_state) == []
    assert fresh_state.used_event_ids == ()
    assert fresh_state.used_nonces == ()
    assert cm.validate_unlock_events(manifest, [], now=now) == []
