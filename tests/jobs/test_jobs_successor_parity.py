"""Jobs-only successor parity audit tests for #461 / #438 Jobs parts (module:jobs)."""

from __future__ import annotations

import ast
import copy
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from pipeline.jobs import canonical
from pipeline.jobs.outcome_integrity import inspect_verified_outcome_integrity
from tests.jobs.test_outcome_integrity import _job_for, _with_current_capability, _world
from tests.jobs.test_ws2a_admission import descriptor, minimal_elf

ROOT = Path(__file__).resolve().parents[2]
JOBS_CLI = [sys.executable, "-m", "pipeline.jobs"]
JOB_ID = "tsk_0123456789abcdef"
DOC = ROOT / "docs" / "jobs" / "JOBS_SUCCESSOR_PARITY_MATRIX.md"
APP = ROOT / "app"
JOBS = ROOT / "pipeline" / "jobs"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _cli(
    command: str,
    payload: dict[str, Any] | None = None,
    *,
    raw: str | None = None,
    extra_args: list[str] | None = None,
    timeout: int = 60,
) -> subprocess.CompletedProcess[str]:
    args = list(JOBS_CLI) + ([command] if command else []) + (extra_args or [])
    text = raw if raw is not None else json.dumps(payload if payload is not None else {})
    return subprocess.run(
        args,
        cwd=ROOT,
        input=text,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _store(root: Path, data: bytes) -> tuple[str, str]:
    sha = hashlib.sha256(data).hexdigest()
    path = root / "var" / "artifacts" / "sha256" / sha
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return sha, f"var/artifacts/sha256/{sha}"


def _files(root: Path) -> set[str]:
    return {
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if path.is_file()
    }


def _general_payload(
    root: Path,
    *,
    auto_contract: bool = True,
    defect: str = "null pointer dereference in parser",
    contract: bytes | None = None,
    elf: bytes | None = None,
    case_items: list[Any] | None = None,
    job_id: str = JOB_ID,
) -> tuple[dict[str, Any], str]:
    root.mkdir(parents=True, exist_ok=True)
    elf_bytes = minimal_elf() if elf is None else elf
    binary_sha, binary_ref = _store(root, elf_bytes)
    items = (
        case_items
        if case_items is not None
        else [
            descriptor("case-ok", "valid_regression", ["sample", "ok"], 0),
            descriptor("case-bad", "invalid_poc", ["sample", "bad"], 1),
        ]
    )
    case_files = []
    for index, item in enumerate(items, start=1):
        raw = item if isinstance(item, bytes) else json.dumps(item).encode("utf-8")
        _sha, ref = _store(root, raw)
        case_files.append({"name": f"case-{index}.json", "artifact_ref": ref})
    payload: dict[str, Any] = {
        "root": str(root),
        "job_id": job_id,
        "original_name": "sample.bin",
        "binary_ref": binary_ref,
        "binary_sha256": binary_sha,
        "case_files": case_files,
        "request": {},
        "auto_contract": auto_contract,
        "defect": defect,
    }
    if contract is not None:
        _csha, cref = _store(root, contract)
        payload["contract_ref"] = cref
    return payload, binary_sha


def _auto_job(root: Path, **overrides: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    payload, binary_sha = _general_payload(root, **overrides)
    proc = _cli("build-general", payload)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    job = json.loads(proc.stdout)
    return job, payload


def _contract_doc(root: Path, job: dict[str, Any]) -> dict[str, Any]:
    contract = job["contract"]
    return json.loads((root / contract["artifact_ref"]).read_text(encoding="utf-8"))


def _valid_binding_contract(binary_sha: str, case_set_sha: str) -> bytes:
    return json.dumps(
        {
            "schema_version": "ContractBindingV1",
            "binary_sha256": binary_sha,
            "case_set_sha256": case_set_sha,
        }
    ).encode("utf-8")


def _case_set_sha() -> str:
    items = [
        descriptor("case-ok", "valid_regression", ["sample", "ok"], 0),
        descriptor("case-bad", "invalid_poc", ["sample", "bad"], 1),
    ]
    from tests.jobs.test_ws2a_admission import canonical_case_from_descriptor

    return canonical.case_set_sha(
        [canonical_case_from_descriptor(item) for item in items]
    )


def _persist_world(
    tmp_path: Path, *, current_capability: bool = False
) -> tuple[dict[str, Any], str, Path]:
    world = _world(tmp_path)
    if current_capability:
        world = _with_current_capability(world)
    job_id = world["outcome"]["job"]["job_id"]
    directory = tmp_path / "var" / "artifacts" / job_id
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "outcome-v2.json").write_text(
        json.dumps(world["outcome"], indent=2, sort_keys=True), encoding="utf-8"
    )
    (directory / "verification-evidence-bundle.json").write_text(
        json.dumps(world["bundle"], indent=2, sort_keys=True), encoding="utf-8"
    )
    return world, job_id, directory


def _assert_error(proc: subprocess.CompletedProcess[str], code: str = "invalid_request") -> None:
    assert proc.returncode == 2, (proc.returncode, proc.stdout, proc.stderr)
    payload = json.loads(proc.stdout)
    assert payload == {"error": code}, payload


# ---------------------------------------------------------------------------
# Parity matrix document
# ---------------------------------------------------------------------------


def test_parity_matrix_document_records_scope_and_findings() -> None:
    text = DOC.read_text(encoding="utf-8")
    for token in (
        "#461",
        "f9c4f7a7bea4179e890a92b80e1061259538533c",
        "#438",
        "9bb3c0bbff81354bdcd1337ad9e2199fb59e941e",
        "Jobs-only",
        "persisted RepairJobV1/Outcome/Evidence data source",
        "no GUI direct imports of Jobs private logic",
        "API/CLI/GUI shared job_id/binding/persisted state",
        "missing/wrong/expired binding fail closed",
        "GUI/API never create verdict",
        "error output compatibility",
        "G-1",
        "O-1",
        "O-2",
        "G-2",
        "auto_contract",
        "no production code change",
        "not acceptance",
        "not an approval",
        "not a merge",
        "not a Gate A–E PASS",
    ):
        assert token in text, token
    assert "| PASS |" not in text
    assert "| ACCEPTED |" not in text
    assert "not merged or accepted here" in text


# ---------------------------------------------------------------------------
# Auto-contract / persisted RepairJobV1 source
# ---------------------------------------------------------------------------


def test_build_general_auto_contract_persists_job_and_contract_cas(tmp_path: Path) -> None:
    payload, binary_sha = _general_payload(tmp_path)
    before = _files(tmp_path)
    proc = _cli("build-general", payload)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    job = json.loads(proc.stdout)
    assert job["schema_version"] == "RepairJobV1"
    assert job["job_id"] == JOB_ID
    assert job["intake_mode"] == "general_upload"
    assert job["admission"]["status"] == "accepted"
    assert job["admission"]["reason_codes"] == []
    contract = job["contract"]
    assert contract["schema"] == "RepairContractV1"
    assert contract["sha256"] == contract["artifact_ref"].rsplit("/", 1)[-1]
    assert (tmp_path / contract["artifact_ref"]).is_file()
    doc = _contract_doc(tmp_path, job)
    assert canonical.sha256_hex(
        json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
    ) == contract["sha256"]
    assert doc["schema_version"] == "RepairContractV1"
    assert doc["binary_sha256"] == binary_sha
    assert doc["case_set_sha256"] == job["cases"]["case_set_sha256"]
    assert doc["defect_class"] == "null-pointer-dereference"
    assert doc["criteria_source"]["kind"] == "documented_process"
    assert "human approval is required" in doc["criteria_source"]["reference"]
    assert doc["contract_id"].startswith("rc_")
    assert job["execution"] == {"status": "not_started"}
    assert job["proofs"]["behaviour"]["status"] == "not_run"
    assert job["proofs"]["compliance"]["status"] == "not_run"
    assert "verdict" not in job and "outcome" not in job
    new_files = _files(tmp_path) - before
    assert new_files == {contract["artifact_ref"]}
    assert not any("verdict" in name or "outcome" in name for name in _files(tmp_path))

    verify = _cli("verify", {"root": str(tmp_path), "job": job})
    assert verify.returncode == 0, verify.stdout + verify.stderr
    assert json.loads(verify.stdout) == {"errors": []}


def test_build_general_without_auto_contract_stays_analysis_only(tmp_path: Path) -> None:
    payload, _binary_sha = _general_payload(tmp_path, auto_contract=False)
    before = _files(tmp_path)
    proc = _cli("build-general", payload)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    job = json.loads(proc.stdout)
    assert job["job_id"] == JOB_ID
    assert job["admission"]["status"] == "analysis_only"
    assert "contract_missing" in job["admission"]["reason_codes"]
    assert job["contract"] is None
    assert _files(tmp_path) == before
    assert "verdict" not in job
    verify = _cli("verify", {"root": str(tmp_path), "job": job})
    assert verify.returncode == 0
    assert json.loads(verify.stdout) == {"errors": []}


def test_auto_contract_never_overrides_explicit_or_invalid_contract(
    tmp_path: Path,
) -> None:
    cases = [
        descriptor("case-ok", "valid_regression", ["sample", "ok"], 0),
        descriptor("case-bad", "invalid_poc", ["sample", "bad"], 1),
    ]
    binary_sha = canonical.sha256_hex(minimal_elf())
    case_set_sha = _case_set_sha()

    # Wrong explicit ContractBindingV1 + auto_contract=True must not be replaced.
    wrong = _valid_binding_contract("0" * 64, "f" * 64)
    payload, _ = _general_payload(
        tmp_path / "wrong", contract=wrong, auto_contract=True, case_items=cases
    )
    job = json.loads(_cli("build-general", payload).stdout)
    assert job["admission"]["status"] == "analysis_only"
    assert "contract_binding_mismatch" in job["admission"]["reason_codes"]
    assert job["contract"] is not None
    assert job["contract"]["schema"] == "ContractBindingV1"
    assert job["contract"]["binary_sha256"] == "0" * 64

    # Invalid contract shape + auto_contract=True stays analysis_only, no auto draft.
    invalid = b'{"schema_version": "ContractBindingV1"}'
    payload, _ = _general_payload(
        tmp_path / "invalid", contract=invalid, auto_contract=True, case_items=cases
    )
    job = json.loads(_cli("build-general", payload).stdout)
    assert job["admission"]["status"] == "analysis_only"
    assert "contract_invalid" in job["admission"]["reason_codes"]
    assert job["contract"] is None

    # Valid explicit ContractBindingV1 wins over auto_contract=True.
    bound = _valid_binding_contract(binary_sha, case_set_sha)
    payload, _ = _general_payload(
        tmp_path / "bound", contract=bound, auto_contract=True, case_items=cases
    )
    job = json.loads(_cli("build-general", payload).stdout)
    assert job["admission"]["status"] == "accepted"
    assert job["contract"]["schema"] == "ContractBindingV1"

    # Unsupported ELF and invalid-only cases never get an auto contract.
    payload, _ = _general_payload(
        tmp_path / "unsupported",
        auto_contract=True,
        elf=minimal_elf(etype=3),
        case_items=cases,
    )
    job = json.loads(_cli("build-general", payload).stdout)
    assert job["admission"]["status"] == "unsupported"
    assert job["contract"] is None

    payload, _ = _general_payload(
        tmp_path / "invalid-cases",
        auto_contract=True,
        case_items=[{"case_id": "bad"}],
    )
    job = json.loads(_cli("build-general", payload).stdout)
    assert job["admission"]["status"] == "analysis_only"
    assert job["contract"] is None


def test_auto_contract_wrong_binding_and_tamper_fail_closed(tmp_path: Path) -> None:
    job, payload = _auto_job(tmp_path)
    contract = job["contract"]
    original = _contract_doc(tmp_path, job)
    tampered = copy.deepcopy(original)
    tampered["binary_sha256"] = "0" * 64
    _tsha, tref = _store(tmp_path, json.dumps(tampered, sort_keys=True).encode("utf-8"))

    # A tampered binding supplied as explicit contract is never overridden by auto.
    wrong_payload = {**payload, "contract_ref": tref, "auto_contract": True}
    wrong = json.loads(_cli("build-general", wrong_payload).stdout)
    assert wrong["admission"]["status"] == "analysis_only"
    assert "contract_binding_mismatch" in wrong["admission"]["reason_codes"]
    assert wrong["contract"] is not None
    assert wrong["contract"]["binary_sha256"] == "0" * 64
    assert wrong["contract"]["sha256"] == tref.rsplit("/", 1)[-1]

    # Tampering the persisted contract CAS makes verify fail closed.
    contract_path = tmp_path / contract["artifact_ref"]
    contract_path.write_bytes(json.dumps(tampered, sort_keys=True).encode("utf-8"))
    verify = _cli("verify", {"root": str(tmp_path), "job": job})
    assert verify.returncode == 0
    errors = json.loads(verify.stdout)["errors"]
    assert errors, verify.stdout

    # Restore and tamper the binary CAS.
    contract_path.write_bytes(
        json.dumps(original, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
    )
    binary_path = tmp_path / payload["binary_ref"]
    binary_bytes = binary_path.read_bytes()
    binary_path.write_bytes(b"tampered-binary")
    verify = _cli("verify", {"root": str(tmp_path), "job": job})
    assert json.loads(verify.stdout)["errors"]
    binary_path.write_bytes(binary_bytes)
    assert json.loads(_cli("verify", {"root": str(tmp_path), "job": job}).stdout) == {
        "errors": []
    }

    # Missing contract artifact also fails closed.
    contract_path.unlink()
    verify = _cli("verify", {"root": str(tmp_path), "job": job})
    assert json.loads(verify.stdout)["errors"]
    assert not any("verdict" in name or "outcome" in name for name in _files(tmp_path))


# ---------------------------------------------------------------------------
# Error output compatibility
# ---------------------------------------------------------------------------


def test_build_general_and_cli_error_output_compatibility(tmp_path: Path) -> None:
    payload, _ = _general_payload(tmp_path)
    bad_cases: list[tuple[str, dict[str, Any]]] = []
    for mutate in (
        lambda p: p.pop("binary_ref"),
        lambda p: p.update(binary_ref="../escape"),
        lambda p: p.update(binary_ref="var/artifacts/sha256/" + "0" * 64),
        lambda p: p.update(binary_sha256="0" * 64),
        lambda p: p["case_files"][0].pop("artifact_ref"),
        lambda p: p["case_files"][0].update(artifact_ref="../escape"),
        lambda p: p.update(contract_ref="var/artifacts/sha256/" + "0" * 64),
    ):
        item = copy.deepcopy(payload)
        mutate(item)
        bad_cases.append(("build-general", item))
    for command, item in bad_cases:
        _assert_error(_cli(command, item))

    # Malformed / non-object stdin and malformed command lines.
    _assert_error(_cli("build-general", raw="{not-json"))
    _assert_error(_cli("build-general", raw="[]"))
    _assert_error(_cli("build-general", raw=""))
    _assert_error(_cli(""))
    _assert_error(_cli("unknown-command", {}))
    _assert_error(_cli("build-general", extra_args=["extra"]))

    # inspect-outcome type errors and execute-s1 caller authority are invalid_request.
    _assert_error(_cli("inspect-outcome", {"root": str(tmp_path), "outcome": []}))
    _assert_error(
        _cli(
            "inspect-outcome",
            {"root": str(tmp_path), "outcome": {}, "evidence_bundle": []},
        )
    )
    _assert_error(
        _cli(
            "inspect-outcome",
            {"root": str(tmp_path), "outcome": {}, "job": ["bad"]},
        )
    )
    _assert_error(
        _cli(
            "execute-s1",
            {
                "root": str(tmp_path),
                "job": {"job_id": JOB_ID},
                "strategy_artifact": {},
                "backend": "caller-selected",
            },
        )
    )

    # verify keeps the historical {"errors": [...]} shape (exit 0), including
    # the missing/non-object job compatibility path.
    verify_missing = _cli("verify", {"root": str(tmp_path), "job": None})
    assert verify_missing.returncode == 0
    assert json.loads(verify_missing.stdout) == {"errors": ["job: missing"]}
    verify_absent = _cli("verify", {"root": str(tmp_path)})
    assert verify_absent.returncode == 0
    assert json.loads(verify_absent.stdout) == {"errors": ["job: missing"]}


# ---------------------------------------------------------------------------
# Persisted OutcomeV2 / EvidenceBundle read-only data source
# ---------------------------------------------------------------------------


def test_persisted_outcome_evidence_cli_read_only_source(tmp_path: Path) -> None:
    world, job_id, _directory = _persist_world(tmp_path, current_capability=True)
    before = _files(tmp_path)
    hashes = {
        rel: hashlib.sha256((tmp_path / rel).read_bytes()).hexdigest()
        for rel in sorted(before)
    }
    payload = {"root": str(tmp_path), "job_id": job_id}

    inspect = _cli("outcome-inspect", payload)
    assert inspect.returncode == 0, inspect.stdout + inspect.stderr
    outcome_doc = json.loads(inspect.stdout)
    assert outcome_doc["status"] == "valid"
    assert outcome_doc["valid"] is True
    assert outcome_doc["claim_status"] == "verified"
    assert outcome_doc["verifier_executed"] is False
    assert outcome_doc["outcome_mutated"] is False

    validate = _cli("outcome-validate", payload)
    assert validate.returncode == 0
    assert json.loads(validate.stdout)["valid"] is True
    assert json.loads(validate.stdout)["verifier_executed"] is False

    evidence = _cli("evidence-inspect", payload)
    assert evidence.returncode == 0
    evidence_doc = json.loads(evidence.stdout)
    assert evidence_doc["status"] == "valid"
    assert evidence_doc["valid"] is True
    assert evidence_doc["verifier_executed"] is False
    assert evidence_doc["outcome_mutated"] is False
    ev_validate = _cli("evidence-validate", payload)
    assert ev_validate.returncode == 0
    assert json.loads(ev_validate.stdout)["valid"] is True

    # inspect-outcome: persisted Job + Outcome + Evidence, read-only.
    job = _job_for(world)
    inspected = _cli(
        "inspect-outcome",
        {
            "root": str(tmp_path),
            "outcome": world["outcome"],
            "evidence_bundle": world["bundle"],
            "job": job,
        },
    )
    assert inspected.returncode == 0, inspected.stdout + inspected.stderr
    integrity = json.loads(inspected.stdout)
    assert integrity["ok"] is True
    assert integrity["status"] == "verified"
    assert integrity["job_binary"]["ok"] is True
    assert integrity["verifier_executed"] is False
    assert integrity["outcome_mutated"] is False
    assert "verdict" not in integrity

    # Omitting job preserves the documented compatibility warning (GUI passes it).
    no_job = _cli(
        "inspect-outcome",
        {
            "root": str(tmp_path),
            "outcome": world["outcome"],
            "evidence_bundle": world["bundle"],
        },
    )
    assert no_job.returncode == 0
    no_job_doc = json.loads(no_job.stdout)
    assert no_job_doc["ok"] is True
    assert no_job_doc["job_binary"]["supplied"] is False
    assert "job_binary_binding_not_checked" in no_job_doc["warnings"]

    after = _files(tmp_path)
    assert after == before
    assert {
        rel: hashlib.sha256((tmp_path / rel).read_bytes()).hexdigest()
        for rel in sorted(after)
    } == hashes
    assert not any("verdict" in name for name in after)


def test_outcome_evidence_cli_missing_tampered_and_invalid_requests(tmp_path: Path) -> None:
    world, job_id, directory = _persist_world(tmp_path)
    payload = {"root": str(tmp_path), "job_id": job_id}

    # Invalid request shapes / job ids -> exit 2 {"error": "invalid_request"}.
    for bad_payload in (
        {"root": str(tmp_path)},
        {"root": str(tmp_path), "job_id": "../escape"},
        {"root": str(tmp_path), "job_id": "tsk_short"},
        {"root": str(tmp_path), "job_id": job_id, "job": {}},
    ):
        for command in (
            "outcome-inspect",
            "outcome-validate",
            "evidence-inspect",
            "evidence-validate",
        ):
            _assert_error(_cli(command, bad_payload))

    # A persisted binding mismatch is invalid and validate exits 1; no writes.
    tampered = copy.deepcopy(world["outcome"])
    tampered["bindings"]["binary_sha256"] = "b" * 64
    outcome_path = directory / "outcome-v2.json"
    outcome_path.write_text(json.dumps(tampered, indent=2, sort_keys=True), encoding="utf-8")
    tampered_bytes = outcome_path.read_bytes()
    inspect = _cli("outcome-inspect", payload)
    assert inspect.returncode == 0
    doc = json.loads(inspect.stdout)
    assert doc["status"] == "invalid"
    assert doc["valid"] is False
    assert doc["verifier_executed"] is False
    assert doc["outcome_mutated"] is False
    assert _cli("outcome-validate", payload).returncode == 1
    evidence = _cli("evidence-inspect", payload)
    assert evidence.returncode == 0
    assert json.loads(evidence.stdout)["valid"] is False
    assert _cli("evidence-validate", payload).returncode == 1
    assert outcome_path.read_bytes() == tampered_bytes
    assert not any("verdict" in name for name in _files(tmp_path))

    # Missing persisted artifacts -> missing/invalid, validate exit 1; never valid.
    missing_root = tmp_path / "missing-root"
    missing_root.mkdir()
    missing_payload = {"root": str(missing_root), "job_id": JOB_ID}
    missing = _cli("outcome-inspect", missing_payload)
    assert missing.returncode == 0
    missing_doc = json.loads(missing.stdout)
    assert missing_doc["status"] == "missing"
    assert missing_doc["valid"] is False
    assert _cli("outcome-validate", missing_payload).returncode == 1
    missing_evidence = json.loads(_cli("evidence-inspect", missing_payload).stdout)
    assert missing_evidence["status"] == "missing"
    assert missing_evidence["valid"] is False
    assert _cli("evidence-validate", missing_payload).returncode == 1


# ---------------------------------------------------------------------------
# Missing / wrong / expired binding fail closed
# ---------------------------------------------------------------------------


def test_inspect_outcome_missing_and_wrong_binding_fail_closed(tmp_path: Path) -> None:
    world = _with_current_capability(_world(tmp_path))
    job = _job_for(world)
    outcome = world["outcome"]
    bundle = world["bundle"]
    before_outcome = copy.deepcopy(outcome)
    before_bundle = copy.deepcopy(bundle)
    before_files = _files(tmp_path)

    unset = object()

    def inspect(
        job_value: Any,
        *,
        outcome_value: Any = unset,
        bundle_value: Any = unset,
    ) -> dict[str, Any]:
        payload = {
            "root": str(tmp_path),
            "outcome": outcome if outcome_value is unset else outcome_value,
            "evidence_bundle": bundle if bundle_value is unset else bundle_value,
        }
        if job_value is not None:
            payload["job"] = job_value
        proc = _cli("inspect-outcome", payload)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        result = json.loads(proc.stdout)
        assert result["verifier_executed"] is False
        assert result["outcome_mutated"] is False
        return result

    valid = inspect(job)
    assert valid["ok"] is True
    assert valid["status"] == "verified"

    wrong_id = inspect(_job_for(world, job_id="tsk_ffffffffffffffff"))
    assert wrong_id["ok"] is False
    assert wrong_id["status"] == "integrity_error"
    assert "job_identity_mismatch" in wrong_id["issues"]

    missing_binary = inspect(
        {"schema_version": "RepairJobV1", "job_id": outcome["job"]["job_id"]}
    )
    assert missing_binary["ok"] is False
    assert "job_binary_binding_missing_or_invalid" in missing_binary["issues"]

    wrong_binary = inspect(_job_for(world, binary_sha256="c" * 64))
    assert wrong_binary["ok"] is False
    assert "outcome_binary_binding_mismatch" in wrong_binary["issues"]

    no_bundle = inspect(job, bundle_value=None)
    assert no_bundle["job_binary"]["supplied"] is True
    assert no_bundle["ok"] is False
    assert "evidence_bundle_missing" in no_bundle["issues"]
    assert no_bundle["job_binary"]["ok"] is True

    # Missing candidate CAS -> fail closed; remove after the read-only checks.
    candidate = tmp_path / "var" / "artifacts" / "sha256" / world["candidate_sha"]
    candidate_bytes = candidate.read_bytes()
    candidate.unlink()
    missing_candidate = inspect(job)
    assert missing_candidate["ok"] is False
    assert "candidate_artifact_missing" in missing_candidate["issues"]
    candidate.write_bytes(candidate_bytes)

    # Wrong capability binding -> fail closed.
    wrong_capability = copy.deepcopy(outcome)
    wrong_capability["bindings"]["capability_profile_sha256"] = "d" * 64
    bad_cap = inspect(job, outcome_value=wrong_capability)
    assert bad_cap["ok"] is False
    assert bad_cap["status"] == "integrity_error"

    assert outcome == before_outcome
    assert bundle == before_bundle
    assert _files(tmp_path) == before_files


def test_expired_legacy_binding_fails_closed(tmp_path: Path) -> None:
    world = _world(tmp_path)
    job = _job_for(world)
    outcome = world["outcome"]
    before = copy.deepcopy(outcome)
    sgt = timezone(timedelta(hours=8))

    last_allowed = datetime(2026, 12, 31, 23, 59, 58, tzinfo=sgt)
    allowed = inspect_verified_outcome_integrity(
        outcome, root=tmp_path, evidence_bundle=world["bundle"], job=job, now=last_allowed
    )
    assert allowed["ok"] is True
    assert allowed["legacy_policy"] == "LEGACY_S1_MAPPED_NULL_CAPABILITY_V1"

    at_cutoff = datetime(2026, 12, 31, 23, 59, 59, tzinfo=sgt)
    expired = inspect_verified_outcome_integrity(
        outcome, root=tmp_path, evidence_bundle=world["bundle"], job=job, now=at_cutoff
    )
    assert expired["ok"] is False
    assert expired["status"] == "integrity_error"
    assert "legacy_null_capability_stop_reached" in expired["issues"]
    assert expired["verifier_executed"] is False
    assert expired["outcome_mutated"] is False

    after = datetime(2027, 1, 1, 0, 0, 0, tzinfo=sgt)
    expired_after = inspect_verified_outcome_integrity(
        outcome, root=tmp_path, evidence_bundle=world["bundle"], job=job, now=after
    )
    assert expired_after["ok"] is False
    assert "legacy_null_capability_stop_reached" in expired_after["issues"]
    assert expired_after["legacy_policy"] is None

    invalid_clock = inspect_verified_outcome_integrity(
        outcome,
        root=tmp_path,
        evidence_bundle=world["bundle"],
        job=job,
        now=datetime(2026, 12, 19, 16, 0),
    )
    assert invalid_clock["ok"] is False
    assert "legacy_policy_clock_invalid" in invalid_clock["issues"]

    production = inspect_verified_outcome_integrity(
        outcome,
        root=tmp_path,
        evidence_bundle=world["bundle"],
        job=job,
        production_mode=True,
    )
    assert production["ok"] is False
    assert "legacy_null_capability_production_forbidden" in production["issues"]
    assert outcome == before


# ---------------------------------------------------------------------------
# GUI/API boundary: no direct imports, shared state, no verdict creation
# ---------------------------------------------------------------------------


def _app_imports() -> dict[str, set[str]]:
    imports: dict[str, set[str]] = {}
    for path in sorted(APP.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        names: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                names.add(node.module)
        imports[path.relative_to(APP).as_posix()] = names
    return imports


def test_gui_api_have_no_direct_jobs_private_imports() -> None:
    for name, imports in _app_imports().items():
        assert not any(
            module == "pipeline" or module.startswith("pipeline.") for module in imports
        ), (name, imports)
    # Runtime import check: app.workspaces and app.g4 load no pipeline modules.
    for module in ("app.workspaces", "app.g4"):
        code = "\n".join(
            [
                "import sys",
                f"import {module}",
                "loaded = sorted(n for n in sys.modules if n == 'pipeline'",
                "    or n.startswith('pipeline.'))",
                "print('|'.join(loaded))",
            ]
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert proc.stdout.strip() == "", (module, proc.stdout)

    for path in sorted(APP.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        for private in (
            "pipeline.jobs.",
            "build_general_job",
            "inspect_verified_outcome_integrity",
            "execute_s1_job",
            "outcome_evidence_cli",
        ):
            assert private not in text, (path.name, private)

    g4 = (ROOT / "app" / "g4.py").read_text(encoding="utf-8")
    assert '[sys.executable, "-m", "pipeline.jobs", command]' in g4
    assert "def _jobs_call" in g4
    assert '"build-general"' in g4
    assert '"verify"' in g4
    assert "shell=True" not in g4

    workspaces = (ROOT / "app" / "workspaces.py").read_text(encoding="utf-8")
    assert 'JOBS_CLI_MODULE = "pipeline.jobs"' in workspaces
    assert '"-m", JOBS_CLI_MODULE, "inspect-outcome"' in workspaces
    assert '"job": job' in workspaces
    assert "_run_jobs_integrity_cli(outcome, evidence_bundle, job)" in workspaces
    assert "def _valid_jobs_integrity_result" in workspaces
    assert "shell=True" not in workspaces
    # Jobs production modules do not import GUI/app or scripts/benchmark.
    for path in sorted(JOBS.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        modules: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                modules.add(node.module)
        assert not any(
            module.startswith(("app", "scripts", "benchmark")) for module in modules
        ), (path.name, modules)


def test_shared_job_id_binding_and_persisted_state_across_boundaries(tmp_path: Path) -> None:
    job, _payload = _auto_job(tmp_path)
    contract_doc = _contract_doc(tmp_path, job)
    assert job["job_id"] == JOB_ID
    assert re.fullmatch(r"[0-9a-f]{64}", job["provenance"]["request_fingerprint"])
    assert job["binary"]["sha256"] == contract_doc["binary_sha256"]
    assert job["cases"]["case_set_sha256"] == contract_doc["case_set_sha256"]
    assert job["provenance"]["contract_sha256"] == job["contract"]["sha256"]
    assert job["provenance"]["binary_sha256"] == job["binary"]["sha256"]
    assert job["provenance"]["case_set_sha256"] == job["cases"]["case_set_sha256"]

    g4 = (ROOT / "app" / "g4.py").read_text(encoding="utf-8")
    for token in (
        'job["job_id"]',
        'job["provenance"]["contract_sha256"]',
        'job["provenance"]["request_fingerprint"]',
        'job["binary"]["sha256"]',
        '"repair_job"',
        '"job_id": job_id',
        '"binary_ref": binary_ref',
        '"binary_sha256": binary_sha',
        '"case_files"',
        '"contract_ref"',
        '"idempotency_key"',
    ):
        assert token in g4, token

    workspaces = (ROOT / "app" / "workspaces.py").read_text(encoding="utf-8")
    for token in (
        '"job_id": job.get("job_id")',
        '"request_fingerprint": provenance.get("request_fingerprint")',
        '"binary_sha256": (job.get("binary") or {}).get("sha256")',
        '"contract_sha256": provenance.get("contract_sha256")',
        '"case_set_sha256": (job.get("cases") or {}).get("case_set_sha256")',
        'job.get("job_id") != task.get("id")',
        'task.get("repair_job")',
    ):
        assert token in workspaces, token

    world = _with_current_capability(_world(tmp_path))
    world_job_id = world["outcome"]["job"]["job_id"]
    assert re.fullmatch(r"tsk_[a-f0-9]{16}", world_job_id)
    valid = _cli(
        "inspect-outcome",
        {
            "root": str(tmp_path),
            "outcome": world["outcome"],
            "evidence_bundle": world["bundle"],
            "job": _job_for(world),
        },
    )
    assert valid.returncode == 0
    result = json.loads(valid.stdout)
    assert result["ok"] is True
    assert result["job_binary"]["expected_sha256"] == world["outcome"]["bindings"]["binary_sha256"]


def test_gui_api_product_paths_never_create_verdict() -> None:
    verdict_writers = ("write_text", "write_bytes", "dump", "open", "save", "replace")
    for name in ("workspaces.py", "g4.py", "api.py"):
        path = APP / name
        text = path.read_text(encoding="utf-8")
        assert "VerdictV1" not in text, name
        tree = ast.parse(text)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                call_text = ast.unparse(node)
                func = ast.unparse(node.func)
                if "verdict" in call_text.lower() and any(
                    token in func for token in verdict_writers
                ):
                    raise AssertionError((name, node.lineno, func, call_text[:120]))
    assert "verdict.json" not in (APP / "workspaces.py").read_text(encoding="utf-8")
    assert "verdict.json" not in (APP / "g4.py").read_text(encoding="utf-8")
    # app/api.py only reads a persisted legacy verdict; no write with verdict.json.
    api_text = (APP / "api.py").read_text(encoding="utf-8")
    assert '_read_task_file(task_id, "verdict.json")' in api_text
    # Jobs public CLI source emits no VerdictV1 / verdict.json.
    for path in sorted(JOBS.glob("*.py")):
        text = path.read_text(encoding="utf-8")
        assert "VerdictV1" not in text, path.name
        assert "verdict.json" not in text, path.name

    with tempfile.TemporaryDirectory(prefix="w5-no-verdict-") as tmp:
        temp_root = Path(tmp)
        job, _payload = _auto_job(temp_root)
        assert "verdict" not in job
        verify = _cli("verify", {"root": str(temp_root), "job": job})
        assert set(json.loads(verify.stdout)) == {"errors"}
        all_names = {p.name for p in temp_root.rglob("*") if p.is_file()}
        assert not any("verdict" in name for name in all_names)
        assert not any("outcome" in name for name in all_names)


def test_jobs_module_public_command_surface_and_no_verdict_emitter() -> None:
    source = (JOBS / "__main__.py").read_text(encoding="utf-8")
    for command in (
        "build-general",
        "build-legacy",
        "verify",
        "execute-s1",
        "inspect-outcome",
        "outcome-inspect",
        "outcome-validate",
        "evidence-inspect",
        "evidence-validate",
    ):
        assert f'"{command}"' in source, command
    assert "verdict.json" not in source
    assert "VerdictV1" not in source
    # No other public command is silently accepted.
    _assert_error(_cli("", raw="{}"))
    _assert_error(_cli("run-verifier", {"root": str(ROOT)}))
