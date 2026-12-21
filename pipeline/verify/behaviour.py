"""M3 verify-side behaviour proof for S1 candidates (WS2b guest prerequisite).

@Public interface:
    run_s1_behaviour_check(*, context, candidate_path, candidate_sha256,
                           artifact_root, out_dir, timeout=120.0,
                           case_timeout=2.0, now=None, attestation_key=None,
                           attestation_key_id=None,
                           expected_guest_environment=None,
                           expected_trust_root=None,
                           expected_attestation_level="config_record",
                           allowed_attestation_levels=ALL_LEVELS,
                           max_attestation_age_seconds=3600,
                           require_attestation=None, oracle_profile=None,
                           job_request_fingerprint=None) -> dict

Verify independently re-reads and re-validates the frozen inputs (binary,
contract, strategy, case raw artifacts, stdin, candidate) before asking the
guest layer (guest.s1_guest) to execute original and candidate in two fresh
attested snapshots. It then independently checks observation coverage, frozen
input bindings, guest environment and the exit-code expectation for every
frozen case. Only then is a BehaviourProofV1 record written.

Declared oracle scope (OracleExitV1 exit-code/signal/timeout only):
  * every frozen case has exactly one original and one candidate observation;
  * the candidate must not time out and must not terminate by signal;
  * the candidate exit code must equal the frozen case expectation.exit_code;
  * the original observations must be present (their exit code is recorded but
    NOT used as a pass criterion; an invalid PoC may legitimately crash);
  * stdout/stderr raw bytes are recorded in observations but NOT judged because
    the S1 case expectations carry exit_code only; stdout/stderr are listed in
    scope.not_checked and scope.general_equivalence is false. This is not a
    general stdout/stderr equivalence proof.

Production guest attestation (#282): the guest backend is resolved via
guest.lima_backend.resolve_guest_backend() from explicit configuration
(BDRE_GUEST_BACKEND; unset -> None -> not_run/guest_backend_unavailable;
invalid/unsupported -> UnavailableGuestBackend -> backend_unavailable ->
not_run). Any attesting/production backend must present a
GuestAttestationV1 authenticated with the trusted orchestrator HMAC key
(resolved from BDRE_GUEST_ATTESTATION_KEY / BDRE_GUEST_ATTESTATION_KEY_ID or
explicit arguments; never persisted), pinned guest environment, freshness,
isolation, distinct fresh snapshots, confirmed cleanup/teardown and bindings to
S1GuestRecordV1 and the recomputed frozen facts; the actual advertised backend
identity and attestation level are recorded in proof/scope/evidence. A
non-attesting test double (internal test seam only) keeps legacy record checks
and is explicitly labelled test_double_unattested; the generic gate never
verifies it. Missing or invalid attestation never yields passed.

Failure attribution: only candidate exit-code/signal/timeout regressions yield
status "failed". Guest/backend/cleanup/attestation/input/verifier failures
yield status "not_run" with explicit failed checks/reasons, so they never map
to a rejected candidate or a passing proof. Proof bindings include job/intake/
request fingerprint, context, contract, case-set, strategy, original/candidate
SHA, OracleExitV1 profile id/version/SHA and attested backend/attestation SHA.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import stat
import sys
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any

import jsonschema

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import schemas.ws2b0_semantics as wsem  # noqa: E402
from guest import s1_guest  # noqa: E402
from pipeline.verify import attestation as attestation_verify  # noqa: E402
from pipeline.verify.elf64 import ELF64, ELFError  # noqa: E402
from schemas import oracle_semantics  # noqa: E402

CHECKER_ID = "behaviour@ws2b-verify-1"
PROOF_SCHEMA_VERSION = "BehaviourProofV1"
SUPPORTED_ORACLE_PROFILE_ID = "OracleExitV1"
SUPPORTED_ORACLE_PROFILE_VERSION = 1
CONTEXT_SCHEMA_PATH = ROOT / "schemas/S1InputContextV1.schema.json"
CONTRACT_SCHEMA_PATH = ROOT / "schemas/RepairContractV1.schema.json"
STRATEGY_SCHEMA_PATH = ROOT / "schemas/StrategyArtifactV1.schema.json"
ARTIFACT_PREFIX = "var/artifacts/sha256/"
RUNNER_SCRIPT = ROOT / "guest/run_cases.py"


class _Missing(Exception):
    pass


class _Invalid(Exception):
    pass


class _Unsupported(Exception):
    pass


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json(value: object) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def _sha_obj(value: object) -> str:
    return _sha256(_canonical_json(value).encode("utf-8"))


def _check(checks: list[dict[str, Any]], check_id: str, passed: bool, evidence: Any = "") -> bool:
    checks.append({"id": check_id, "passed": bool(passed), "evidence": evidence})
    return bool(passed)


def _validate_schema(doc: Any, schema_path: Path, label: str) -> list[str]:
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    errors = sorted(
        jsonschema.Draft202012Validator(schema).iter_errors(doc), key=lambda e: list(e.path)
    )
    return [
        f"{label} at {'.'.join(str(p) for p in e.path) or '<root>'}: {e.message}" for e in errors
    ]


def _read_regular_nofollow(path: Path, label: str) -> bytes:
    """Open a regular file with O_NOFOLLOW and read it (no symlink swap window)."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise _Invalid(f"{label}: cannot open regular file: {exc}") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise _Invalid(f"{label}: not a regular file")
        chunks = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _load_artifact(root: Path, *, ref: Any, sha: Any, size: Any, label: str) -> bytes:
    if not isinstance(ref, str) or not isinstance(sha, str) or len(sha) != 64:
        raise _Invalid(f"{label}: artifact_ref/sha256 is malformed")
    if any(c not in "0123456789abcdef" for c in sha):
        raise _Invalid(f"{label}: sha256 is not lowercase hex")
    if ref != ARTIFACT_PREFIX + sha:
        raise _Invalid(f"{label}: artifact_ref must be {ARTIFACT_PREFIX}<sha256>")
    if PurePosixPath(ref).parts != ("var", "artifacts", "sha256", sha):
        raise _Invalid(f"{label}: artifact_ref does not have the expected shape")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise _Invalid(f"{label}: declared size is invalid")
    base = Path(root).resolve()
    current = base
    for part in ("var", "artifacts", "sha256", sha):
        current = current / part
        if current.is_symlink():
            raise _Invalid(f"{label}: artifact path contains a symlink ({part})")
    try:
        resolved = current.resolve(strict=True)
    except OSError as exc:
        raise _Missing(f"{label}: artifact is missing") from exc
    expected = base.joinpath("var", "artifacts", "sha256", sha)
    if resolved != expected or not resolved.is_relative_to(base):
        raise _Invalid(f"{label}: artifact escapes artifact_root containment")
    if not resolved.is_file():
        raise _Invalid(f"{label}: artifact is not a regular file")
    data = _read_regular_nofollow(resolved, label)
    if len(data) != size:
        raise _Invalid(f"{label}: actual size {len(data)} != declared size {size}")
    if _sha256(data) != sha:
        raise _Invalid(f"{label}: actual SHA-256 != declared sha256")
    return data


def _validated_job_bindings(
    context: dict[str, Any],
    expected_request_fingerprint: str | None,
) -> dict[str, str]:
    job_id = context.get("job_id")
    intake_mode = context.get("intake_mode")
    provenance = context.get("provenance")
    request_fingerprint = (
        provenance.get("job_request_fingerprint") if isinstance(provenance, dict) else None
    )
    if not isinstance(job_id, str) or not job_id:
        raise _Invalid("context job_id is missing")
    if not isinstance(intake_mode, str) or not intake_mode:
        raise _Invalid("context intake_mode is missing")
    if (
        not isinstance(request_fingerprint, str)
        or len(request_fingerprint) != 64
        or any(char not in "0123456789abcdef" for char in request_fingerprint)
    ):
        raise _Invalid("context provenance.job_request_fingerprint is missing or malformed")
    if expected_request_fingerprint is not None:
        if expected_request_fingerprint != request_fingerprint:
            raise _Invalid("caller job_request_fingerprint does not match the frozen context")
    return {
        "job_id": job_id,
        "intake_mode": intake_mode,
        "request_fingerprint": request_fingerprint,
    }


def _validate_inputs(
    *,
    context: Any,
    candidate_path: str | Path | None,
    candidate_sha256: str | None,
    artifact_root: str | Path,
    out_dir: str | Path,
    expected_request_fingerprint: str | None = None,
) -> dict[str, Any]:
    """Independently validate context, contract, strategy and all inputs."""
    if not isinstance(context, dict):
        raise _Invalid("context must be a JSON object")
    errors = _validate_schema(context, CONTEXT_SCHEMA_PATH, "context")
    if errors:
        raise _Invalid("; ".join(errors[:2]))
    semantic = wsem.validate_input_context_semantics(context)
    if semantic:
        raise _Invalid("; ".join(semantic[:2]))
    job_bindings = _validated_job_bindings(context, expected_request_fingerprint)
    if context.get("strategy") is None:
        raise _Invalid("S1 behaviour proof requires a frozen strategy artifact")
    root = Path(artifact_root)

    binary = _load_artifact(
        root,
        ref=context["binary"]["artifact_ref"],
        sha=context["binary"]["sha256"],
        size=context["binary"]["size"],
        label="binary",
    )
    try:
        ELF64.from_bytes(binary, source="<original>")
    except (ELFError, ValueError) as exc:
        raise _Invalid(f"original binary ELF invalid: {exc}") from exc

    contract_bytes = _load_artifact(
        root,
        ref=context["contract"]["artifact_ref"],
        sha=context["contract"]["sha256"],
        size=context["contract"]["size"],
        label="contract",
    )
    try:
        contract = json.loads(contract_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _Invalid(f"contract JSON invalid: {exc}") from exc
    contract_errors = _validate_schema(contract, CONTRACT_SCHEMA_PATH, "contract")
    if contract_errors:
        raise _Invalid("; ".join(contract_errors[:2]))
    contract_sem = wsem.validate_repair_contract_semantics(contract)
    if contract_sem:
        raise _Invalid("; ".join(contract_sem[:2]))
    if any(
        contract[key] != context["contract"][key]
        for key in ("contract_id", "defect_class", "binary_sha256", "case_set_sha256")
    ):
        raise _Invalid("loaded contract summary does not match context")
    if contract["binary_sha256"] != context["binary"]["sha256"]:
        raise _Invalid("contract binary_sha256 does not match context binary")
    if contract["case_set_sha256"] != context["cases"]["case_set_sha256"]:
        raise _Invalid("contract case_set_sha256 does not match context case-set")

    strategy_bytes = _load_artifact(
        root,
        ref=context["strategy"]["artifact_ref"],
        sha=context["strategy"]["sha256"],
        size=context["strategy"]["size"],
        label="strategy",
    )
    try:
        strategy = json.loads(strategy_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _Invalid(f"strategy JSON invalid: {exc}") from exc
    strategy_errors = _validate_schema(strategy, STRATEGY_SCHEMA_PATH, "strategy")
    if strategy_errors:
        raise _Invalid("; ".join(strategy_errors[:2]))

    candidate_file = Path(candidate_path) if candidate_path is not None else None
    if candidate_file is None:
        raise _Missing("candidate file is missing")
    if candidate_file.is_symlink():
        raise _Invalid("candidate path must not be a symlink")
    try:
        candidate_resolved = candidate_file.resolve(strict=True)
    except OSError as exc:
        raise _Missing("candidate file is missing") from exc
    controlled_roots = (Path(artifact_root).resolve(), Path(out_dir).resolve())
    if not any(candidate_resolved.is_relative_to(root) for root in controlled_roots):
        raise _Invalid("candidate path escapes controlled roots (artifact_root/out_dir)")
    if not candidate_resolved.is_file():
        raise _Invalid("candidate path is not a regular file")
    if not isinstance(candidate_sha256, str) or len(candidate_sha256) != 64:
        raise _Invalid("candidate_sha256 is malformed")
    candidate = _read_regular_nofollow(candidate_resolved, "candidate")
    if _sha256(candidate) != candidate_sha256:
        raise _Invalid("candidate actual SHA-256 != expected candidate_sha256")
    try:
        ELF64.from_bytes(candidate, source="<candidate>")
    except (ELFError, ValueError) as exc:
        raise _Invalid(f"candidate ELF invalid: {exc}") from exc

    plan: dict[str, dict[str, Any]] = {}
    for record in context["cases"]["records"]:
        case_id = record["case_id"]
        expected_exit = record.get("expectation", {}).get("exit_code")
        if not isinstance(expected_exit, int) or isinstance(expected_exit, bool):
            raise _Unsupported(f"case {case_id}: expectation.exit_code is not an integer")
        raw = _load_artifact(
            root,
            ref=record["raw_artifact"]["artifact_ref"],
            sha=record["raw_artifact"]["sha256"],
            size=record["raw_artifact"]["size"],
            label=f"case {case_id} raw_artifact",
        )
        inp = record["input"]
        stdin_sha = inp.get("stdin_sha256")
        if inp.get("stdin_artifact_ref") is not None:
            _load_artifact(
                root,
                ref=inp["stdin_artifact_ref"],
                sha=stdin_sha,
                size=inp.get("stdin_size"),
                label=f"case {case_id} stdin",
            )
        elif stdin_sha is not None or inp.get("stdin_size") is not None:
            raise _Invalid(f"case {case_id}: stdin hash/size without ref")
        stdin_path = (
            f"stdin/stdin-{len(plan)}.bin" if inp.get("stdin_artifact_ref") is not None else None
        )
        plan[case_id] = {
            "expected_exit_code": expected_exit,
            "argv_sha256": _sha_obj(list(inp["argv"])),
            "env_sha256": _sha_obj(dict(inp["env"])),
            "stdin_sha256": stdin_sha,
            "raw_artifact_sha256": _sha256(raw),
            "argv": list(inp["argv"]),
            "env": dict(inp["env"]),
            "stdin_path": stdin_path,
        }
    if len(plan) != len(context["cases"]["records"]):
        raise _Invalid("duplicate case_id in frozen case-set")
    return {
        "job_id": job_bindings["job_id"],
        "intake_mode": job_bindings["intake_mode"],
        "request_fingerprint": job_bindings["request_fingerprint"],
        "context_sha256": wsem.context_sha(context),
        "binary_sha256": _sha256(binary),
        "contract_sha256": _sha256(contract_bytes),
        "case_set_sha256": context["cases"]["case_set_sha256"],
        "strategy_sha256": _sha256(strategy_bytes),
        "candidate_sha256": _sha256(candidate),
        "case_ids": [record["case_id"] for record in context["cases"]["records"]],
        "plan": plan,
    }


def _resolve_backend() -> Any:
    """Resolve the production guest backend from configuration (#282).

    Unset `BDRE_GUEST_BACKEND` returns None (behaviour `not_run` /
    `guest_backend_unavailable`).  Unsupported or invalid configuration
    returns `UnavailableGuestBackend`, whose `provision` fails with
    `S1GuestError("backend_unavailable")` (behaviour `not_run`).  Tests may
    monkeypatch this internal helper with a test-double GuestBackend; a
    test double without the optional attestation hooks remains supported by
    the legacy record-environment checks, while any attesting/production
    backend must provide a valid authenticated GuestAttestationV1.
    """
    from guest import lima_backend  # noqa: PLC0415

    return lima_backend.resolve_guest_backend()


def _backend_has_attestation_hook(backend: Any) -> bool:
    return callable(getattr(backend, "build_attestation", None)) or callable(
        getattr(backend, "verify_attestation", None)
    )


def _oracle_profile_facts(oracle_profile: dict[str, Any] | None) -> dict[str, Any]:
    normative = oracle_semantics.get_normative_profile(
        SUPPORTED_ORACLE_PROFILE_ID, SUPPORTED_ORACLE_PROFILE_VERSION
    )
    if oracle_profile is not None:
        if not isinstance(oracle_profile, dict):
            raise _Unsupported("oracle_profile must be a JSON object")
        if oracle_semantics.canonical_json(oracle_profile) != (
            oracle_semantics.canonical_json(normative)
        ):
            raise _Unsupported("oracle_profile is not the supported normative OracleExitV1 profile")
    return {
        "oracle_profile_id": SUPPORTED_ORACLE_PROFILE_ID,
        "oracle_profile_version": SUPPORTED_ORACLE_PROFILE_VERSION,
        "oracle_profile_sha256": oracle_semantics.oracle_profile_sha256(normative),
        "required_checks": list(oracle_semantics.required_checks(normative)),
        "not_checked": list(oracle_semantics.not_checked_checks(normative)),
        "profile": normative,
    }


def _scope(
    *,
    oracle_facts: dict[str, Any],
    attestation_summary: dict[str, Any],
    backend: dict[str, Any],
) -> dict[str, Any]:
    return {
        "oracle": "candidate_exit_code_only",
        "oracle_profile_id": oracle_facts["oracle_profile_id"],
        "oracle_profile_version": oracle_facts["oracle_profile_version"],
        "oracle_profile_sha256": oracle_facts["oracle_profile_sha256"],
        "required_checks": oracle_facts["required_checks"],
        "not_checked": oracle_facts["not_checked"],
        "checks_candidate_exit_code": True,
        "rejects_candidate_timeout": True,
        "rejects_candidate_signal": True,
        "checks_candidate_stdout": False,
        "checks_candidate_stderr": False,
        "stdout_stderr_recorded_only": True,
        "checks_original_exit_code": False,
        "requires_original_observations": True,
        "requires_frozen_case_set_coverage": True,
        "requires_attested_fresh_guest_snapshots": True,
        "attestation": dict(attestation_summary),
        "backend": dict(backend),
        "guest_input_manifest_file_sha256": "diagnostic_only_not_independently_verified",
        "general_equivalence": False,
        "note": (
            "Behaviour proof covers candidate exit-code/signal/timeout expectations "
            "for the frozen case-set under OracleExitV1 in two independently attested "
            "fresh guest snapshots; stdout/stderr raw bytes are recorded but NOT judged "
            "because case expectations carry exit_code only."
        ),
    }


def _empty_bindings() -> dict[str, Any]:
    return {
        "job_id": None,
        "intake_mode": None,
        "request_fingerprint": None,
        "context_sha256": None,
        "binary_sha256": None,
        "original_sha256": None,
        "contract_sha256": None,
        "case_set_sha256": None,
        "strategy_sha256": None,
        "candidate_sha256": None,
        "guest_record_sha256": None,
        "environment_sha256": None,
        "original_observations_sha256": None,
        "candidate_observations_sha256": None,
        "case_plan_sha256": None,
        "input_manifest_sha256": {"original": None, "candidate": None},
        "runner_script_sha256": None,
        "oracle_profile_id": None,
        "oracle_profile_version": None,
        "oracle_profile_sha256": None,
        "attestation_sha256": None,
        "attestation_level": None,
        "backend_id": None,
    }


def _proof(
    *,
    status: str,
    checks: list[dict[str, Any]],
    bindings: dict[str, Any],
    reasons: list[str],
    case_results: list[dict[str, Any]],
    oracle_facts: dict[str, Any] | None = None,
    attestation_summary: dict[str, Any] | None = None,
    backend: dict[str, Any] | None = None,
) -> dict[str, Any]:
    failed = [item["id"] for item in checks if not item["passed"]]
    oracle = oracle_facts or {
        "oracle_profile_id": None,
        "oracle_profile_version": None,
        "oracle_profile_sha256": None,
        "required_checks": [],
        "not_checked": [],
    }
    att = attestation_summary or {
        "required": False,
        "verified": False,
        "mode": "unattested",
        "attestation_level": None,
        "attestation_sha256": None,
        "trust_root": None,
        "hardware_remote_attestation": False,
        "full_security_proof": False,
    }
    backend_info = backend or {}
    return {
        "schema_version": PROOF_SCHEMA_VERSION,
        "checker": CHECKER_ID,
        "status": status,
        "scope": _scope(oracle_facts=oracle, attestation_summary=att, backend=backend_info),
        "bindings": bindings,
        "checks": checks,
        "failed": failed,
        "reasons": list(dict.fromkeys(reasons)),
        "case_results": case_results,
        "oracle_profile": {
            "profile_id": oracle["oracle_profile_id"],
            "profile_version": oracle["oracle_profile_version"],
            "sha256": oracle["oracle_profile_sha256"],
            "required_checks": oracle["required_checks"],
            "not_checked": oracle["not_checked"],
        },
        "attestation": att,
        "backend": backend_info,
    }


def _write_proof(out_dir: Path, proof: dict[str, Any]) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "behaviour-proof.json").write_text(
        json.dumps(proof, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return proof


def _base64_ok(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        base64.b64decode(value.encode("ascii"), validate=True)
        return True
    except (binascii.Error, UnicodeEncodeError, ValueError):
        return False


def _validate_observation_payload(
    payload: Any,
    *,
    side: str,
    expected: dict[str, Any],
) -> list[str]:
    errors: list[str] = []
    if not isinstance(payload, dict):
        return [f"{side}: observations must be an object"]
    if payload.get("schema_version") != "S1GuestObservationsV1":
        errors.append(f"{side}: wrong observations schema_version")
    if payload.get("side") != side:
        errors.append(f"{side}: wrong side")
    if payload.get("context_sha256") != expected["context_sha256"]:
        errors.append(f"{side}: context_sha256 mismatch")
    binary = payload.get("binary")
    binary_sha = expected["candidate_sha256"] if side == "candidate" else expected["binary_sha256"]
    if not isinstance(binary, dict) or binary.get("sha256") != binary_sha:
        errors.append(f"{side}: binary sha mismatch")
    for forbidden in ("verdict", "passed", "behaviour_passed", "failed"):
        if forbidden in payload:
            errors.append(f"{side}: observations must not declare {forbidden}")
    cases = payload.get("cases")
    if not isinstance(cases, list):
        errors.append(f"{side}: cases is not a list")
        return errors
    for item in cases:
        if not isinstance(item, dict):
            errors.append(f"{side}: case observation is not an object")
            continue
        case_id = item.get("case_id")
        if not isinstance(case_id, str) or not case_id:
            errors.append(f"{side}: case_id missing")
            continue
        for forbidden in ("verdict", "passed", "behaviour_passed", "failed"):
            if forbidden in item:
                errors.append(f"{side}/{case_id}: observation must not declare {forbidden}")
        if not isinstance(item.get("exit_code"), int) and item.get("exit_code") is not None:
            errors.append(f"{side}/{case_id}: exit_code invalid")
        if item.get("signal") is not None and not isinstance(item.get("signal"), str):
            errors.append(f"{side}/{case_id}: signal invalid")
        if not isinstance(item.get("timed_out"), bool):
            errors.append(f"{side}/{case_id}: timed_out invalid")
        for field in ("stdout_b64", "stderr_b64"):
            if not _base64_ok(item.get(field)):
                errors.append(f"{side}/{case_id}: {field} is not base64")
    return errors


def _unattested_backend_identity(backend: Any) -> dict[str, Any]:
    if backend is None:
        return {
            "backend_id": None,
            "kind": "unavailable",
            "implementation": None,
            "implementation_version": None,
            "attestation_level": None,
        }
    cls = type(backend)
    return {
        "backend_id": None,
        "kind": "test_double_unattested",
        "implementation": f"{cls.__module__}.{cls.__qualname__}",
        "implementation_version": None,
        "attestation_level": None,
    }


def _attestation_summary(
    *,
    required: bool,
    mode: str,
    verification: dict[str, Any] | None = None,
    extra_errors: list[str] | None = None,
) -> dict[str, Any]:
    backend = (verification or {}).get("backend") or {}
    errors = list((verification or {}).get("errors") or [])
    errors.extend(extra_errors or [])
    return {
        "required": bool(required),
        "verified": bool(verification and verification.get("verified") and not errors),
        "mode": mode,
        "attestation_level": (verification or {}).get("attestation_level"),
        "attestation_sha256": (verification or {}).get("attestation_sha256"),
        "trust_root": (verification or {}).get("trust_root"),
        "key_id": (verification or {}).get("key_id"),
        "backend_id": backend.get("backend_id"),
        "hardware_remote_attestation": False,
        "full_security_proof": False,
        "errors": errors[:12],
    }


def _expected_attestation_bindings(
    *,
    facts: dict[str, Any],
    expected_plan_sha: str,
    expected_manifests: dict[str, str],
    bindings: dict[str, Any],
) -> dict[str, Any]:
    return {
        "context_sha256": facts["context_sha256"],
        "binary_sha256": facts["binary_sha256"],
        "candidate_sha256": facts["candidate_sha256"],
        "case_plan_sha256": expected_plan_sha,
        "runner_script_sha256": bindings["runner_script_sha256"],
        "environment_sha256": bindings["environment_sha256"],
        "input_manifest_sha256": expected_manifests,
        "observations_sha256": {
            "original": bindings["original_observations_sha256"],
            "candidate": bindings["candidate_observations_sha256"],
        },
    }


def _scope_binding_check(checks: list[dict[str, Any]], *, oracle_facts: dict[str, Any]) -> bool:
    scope = _scope(
        oracle_facts=oracle_facts,
        attestation_summary={"required": False, "verified": False},
        backend={},
    )
    ok = (
        scope["oracle_profile_id"] == oracle_facts["oracle_profile_id"]
        and scope["oracle_profile_version"] == oracle_facts["oracle_profile_version"]
        and scope["oracle_profile_sha256"] == oracle_facts["oracle_profile_sha256"]
        and scope["required_checks"] == oracle_facts["required_checks"]
        and scope["not_checked"] == oracle_facts["not_checked"]
        and scope["checks_candidate_exit_code"] is True
        and scope["rejects_candidate_timeout"] is True
        and scope["rejects_candidate_signal"] is True
        and scope["checks_candidate_stdout"] is False
        and scope["checks_candidate_stderr"] is False
        and scope["stdout_stderr_recorded_only"] is True
        and scope["checks_original_exit_code"] is False
        and scope["general_equivalence"] is False
        and scope["checks_original_exit_code"] is False
        and "stdout_bytes" in scope["not_checked"]
        and "stderr_bytes" in scope["not_checked"]
        and set(scope["required_checks"]) == {"exit_code", "signal", "timeout"}
    )
    _check(
        checks,
        "oracle_profile_scope_explicit",
        ok,
        f"{oracle_facts['oracle_profile_id']}@{oracle_facts['oracle_profile_version']}",
    )
    return ok


def run_s1_behaviour_check(
    *,
    context: dict[str, Any],
    candidate_path: str | Path | None,
    candidate_sha256: str | None,
    artifact_root: str | Path,
    out_dir: str | Path,
    timeout: float = 120.0,
    case_timeout: float = 2.0,
    now: str | datetime | None = None,
    attestation_key: bytes | str | None = None,
    attestation_key_id: str | None = None,
    expected_guest_environment: dict[str, Any] | None = None,
    expected_trust_root: str | None = None,
    expected_attestation_level: str | None = (
        attestation_verify.DEFAULT_EXPECTED_ATTESTATION_LEVEL
    ),
    allowed_attestation_levels: tuple[str, ...] = (
        attestation_verify.DEFAULT_ALLOWED_ATTESTATION_LEVELS
    ),
    max_attestation_age_seconds: int = (attestation_verify.DEFAULT_MAX_ATTESTATION_AGE_SECONDS),
    require_attestation: bool | None = None,
    oracle_profile: dict[str, Any] | None = None,
    job_request_fingerprint: str | None = None,
) -> dict[str, Any]:
    """Produce an independent OracleExitV1-scope BehaviourProofV1 record.

    The proof is bound to job/intake/request fingerprint, frozen context,
    contract, case-set, strategy, original/candidate SHA, the normative
    OracleExitV1 profile (exit_code/signal/timeout only; stdout/stderr are
    recorded-only and listed in `not_checked`), and the authenticated guest
    attestation when an attesting/production backend is used.

    Failure attribution: only candidate exit-code/signal/timeout regressions
    yield status `failed`.  Input/verifier failures, guest/backend crashes,
    cleanup failures and missing/invalid/untrusted attestations yield status
    `not_run` with explicit failed checks/reasons, so they never map to a
    rejected candidate or a passing proof.
    """
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    checks: list[dict[str, Any]] = []
    reasons: list[str] = []
    bindings = _empty_bindings()
    case_results: list[dict[str, Any]] = []
    oracle_facts: dict[str, Any] | None = None
    try:
        oracle_facts = _oracle_profile_facts(oracle_profile)
    except _Unsupported as exc:
        reasons.append(f"unsupported_expectation: {exc}")
        return _write_proof(
            out,
            _proof(
                status="not_run",
                checks=checks,
                bindings=bindings,
                reasons=reasons,
                case_results=case_results,
            ),
        )
    bindings["oracle_profile_id"] = oracle_facts["oracle_profile_id"]
    bindings["oracle_profile_version"] = oracle_facts["oracle_profile_version"]
    bindings["oracle_profile_sha256"] = oracle_facts["oracle_profile_sha256"]
    _scope_binding_check(checks, oracle_facts=oracle_facts)
    try:
        facts = _validate_inputs(
            context=context,
            candidate_path=candidate_path,
            candidate_sha256=candidate_sha256,
            artifact_root=artifact_root,
            out_dir=out,
            expected_request_fingerprint=job_request_fingerprint,
        )
    except _Missing as exc:
        reasons.append(f"input_missing: {exc}")
        return _write_proof(
            out,
            _proof(
                status="not_run",
                checks=checks,
                bindings=bindings,
                reasons=reasons,
                case_results=case_results,
                oracle_facts=oracle_facts,
            ),
        )
    except _Unsupported as exc:
        reasons.append(f"unsupported_expectation: {exc}")
        return _write_proof(
            out,
            _proof(
                status="not_run",
                checks=checks,
                bindings=bindings,
                reasons=reasons,
                case_results=case_results,
                oracle_facts=oracle_facts,
            ),
        )
    except _Invalid as exc:
        _check(checks, "inputs_independently_validated", False, str(exc)[:200])
        reasons.append(f"input_invalid: {exc}")
        return _write_proof(
            out,
            _proof(
                status="not_run",
                checks=checks,
                bindings=bindings,
                reasons=reasons,
                case_results=case_results,
                oracle_facts=oracle_facts,
            ),
        )
    _check(checks, "inputs_independently_validated", True, f"cases={len(facts['case_ids'])}")
    bindings.update(
        {
            "job_id": facts["job_id"],
            "intake_mode": facts["intake_mode"],
            "request_fingerprint": facts["request_fingerprint"],
        }
    )
    _check(
        checks,
        "job_request_binding_recomputed",
        bindings["job_id"] == facts["job_id"]
        and bindings["request_fingerprint"] == facts["request_fingerprint"],
        facts["request_fingerprint"][:16],
    )
    expected_plan = [
        {
            "case_id": case_id,
            "argv_sha256": facts["plan"][case_id]["argv_sha256"],
            "env_sha256": facts["plan"][case_id]["env_sha256"],
            "stdin_sha256": facts["plan"][case_id]["stdin_sha256"],
            "stdin_file": facts["plan"][case_id]["stdin_path"],
            "raw_artifact_sha256": facts["plan"][case_id]["raw_artifact_sha256"],
        }
        for case_id in facts["case_ids"]
    ]
    expected_plan_sha = _sha_obj(expected_plan)
    expected_manifests = {}
    for side, side_sha in (
        ("original", facts["binary_sha256"]),
        ("candidate", facts["candidate_sha256"]),
    ):
        manifest = {
            "schema_version": "S1GuestInputV1",
            "side": side,
            "context_sha256": facts["context_sha256"],
            "binary_sha256": side_sha,
            "case_plan_sha256": expected_plan_sha,
            "case_timeout_seconds": case_timeout,
            "cases": [
                {
                    "case_id": case_id,
                    "argv": facts["plan"][case_id]["argv"],
                    "env": facts["plan"][case_id]["env"],
                    "stdin_path": facts["plan"][case_id]["stdin_path"],
                    "stdin_sha256": facts["plan"][case_id]["stdin_sha256"],
                    "raw_artifact_sha256": facts["plan"][case_id]["raw_artifact_sha256"],
                }
                for case_id in facts["case_ids"]
            ],
        }
        expected_manifests[side] = _sha_obj(manifest)
    bindings.update(
        {
            "context_sha256": facts["context_sha256"],
            "binary_sha256": facts["binary_sha256"],
            "original_sha256": facts["binary_sha256"],
            "contract_sha256": facts["contract_sha256"],
            "case_set_sha256": facts["case_set_sha256"],
            "strategy_sha256": facts["strategy_sha256"],
            "candidate_sha256": facts["candidate_sha256"],
            "case_plan_sha256": expected_plan_sha,
            "input_manifest_sha256": expected_manifests,
            "runner_script_sha256": _sha256(RUNNER_SCRIPT.read_bytes()),
        }
    )
    backend = _resolve_backend()
    if backend is None:
        _check(checks, "guest_execution_completed", False, "guest backend not configured")
        reasons.append("guest_backend_unavailable")
        return _write_proof(
            out,
            _proof(
                status="not_run",
                checks=checks,
                bindings=bindings,
                reasons=reasons,
                case_results=case_results,
                oracle_facts=oracle_facts,
                attestation_summary=_attestation_summary(required=True, mode="backend_unavailable"),
                backend=_unattested_backend_identity(None),
            ),
        )
    attestation_required = (
        require_attestation
        if require_attestation is not None
        else _backend_has_attestation_hook(backend)
    )
    fallback_backend = _unattested_backend_identity(backend)
    guest_out = out / "guest"
    try:
        record = s1_guest.run_s1_observations(
            context=context,
            candidate_path=candidate_path,
            candidate_sha256=candidate_sha256,
            artifact_root=artifact_root,
            out_dir=guest_out,
            backend=backend,
            timeout=timeout,
            case_timeout=case_timeout,
        )
    except s1_guest.S1GuestError as exc:
        if exc.code == "backend_unavailable":
            _check(
                checks,
                "guest_execution_completed",
                False,
                f"backend_unavailable: {exc.detail}"[:200],
            )
            reasons.append(f"guest_backend_unavailable: {exc.detail}")
            return _write_proof(
                out,
                _proof(
                    status="not_run",
                    checks=checks,
                    bindings=bindings,
                    reasons=reasons,
                    case_results=case_results,
                    oracle_facts=oracle_facts,
                    attestation_summary=_attestation_summary(
                        required=attestation_required, mode="backend_unavailable"
                    ),
                    backend=fallback_backend,
                ),
            )
        _check(checks, "guest_execution_completed", False, f"{exc.code}: {exc.detail}"[:200])
        reasons.append(f"guest_error: {exc.code}")
        if exc.code in (
            "attestation_invalid",
            "attestation_failed",
            "isolation_unattested",
            "attestation_verifier_missing",
        ):
            reasons.append("guest_attestation_untrusted")
        if exc.code == "cleanup_unconfirmed":
            reasons.append("guest_cleanup_unconfirmed")
        if exc.code == "snapshot_reused":
            reasons.append("guest_snapshot_reused")
        return _write_proof(
            out,
            _proof(
                status="not_run",
                checks=checks,
                bindings=bindings,
                reasons=reasons,
                case_results=case_results,
                oracle_facts=oracle_facts,
                attestation_summary=_attestation_summary(
                    required=attestation_required, mode="guest_error"
                ),
                backend=fallback_backend,
            ),
        )
    _check(checks, "guest_execution_completed", True, "S1GuestRecordV1")

    guest_dir = out / "guest"
    record_path = guest_dir / "s1-guest-record.json"
    try:
        record_bytes = record_path.read_bytes()
        record_sha = _sha256(record_bytes)
        parsed_record = json.loads(record_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        _check(checks, "guest_record_integrity", False, f"record unreadable: {exc}"[:160])
        reasons.append("guest_record_unreadable")
        return _write_proof(
            out,
            _proof(
                status="not_run",
                checks=checks,
                bindings=bindings,
                reasons=reasons,
                case_results=case_results,
                oracle_facts=oracle_facts,
                attestation_summary=_attestation_summary(
                    required=attestation_required, mode="guest_record_unreadable"
                ),
                backend=fallback_backend,
            ),
        )
    if parsed_record != record:
        _check(checks, "guest_record_integrity", False, "record file != returned record")
        reasons.append("guest_record_mismatch")
        return _write_proof(
            out,
            _proof(
                status="not_run",
                checks=checks,
                bindings=bindings,
                reasons=reasons,
                case_results=case_results,
                oracle_facts=oracle_facts,
                attestation_summary=_attestation_summary(
                    required=attestation_required, mode="guest_record_mismatch"
                ),
                backend=fallback_backend,
            ),
        )
    bindings["guest_record_sha256"] = record_sha
    env = record.get("environment")
    env_sha = env.get("sha256") if isinstance(env, dict) else None
    if isinstance(env, dict) and "sessions" in env:
        env_sha = _sha_obj(env)
    if isinstance(env, dict):
        bindings["environment_sha256"] = record.get("environment_sha256")
    for side in ("original", "candidate"):
        obs = record.get("observations", {}).get(side) if isinstance(record, dict) else None
        if isinstance(obs, dict):
            bindings[f"{side}_observations_sha256"] = obs.get("sha256")
    record_integrity_ok = (
        isinstance(env, dict)
        and env_sha == record.get("environment_sha256")
        and record.get("schema_version") == "S1GuestRecordV1"
        and record.get("context_sha256") == facts["context_sha256"]
        and record.get("binary_sha256") == facts["binary_sha256"]
        and record.get("candidate_sha256") == facts["candidate_sha256"]
        and record.get("case_plan_sha256") == expected_plan_sha
        and record.get("input_manifest_sha256") == expected_manifests
        and record.get("runner_script_sha256") == bindings["runner_script_sha256"]
        and record.get("host_executed") is False
        and record.get("defines_verdict") is False
        and record.get("verdict") is None
    )
    _check(checks, "guest_record_integrity", record_integrity_ok, "bindings/isolation declaration")
    if not record_integrity_ok:
        reasons.append("guest_record_integrity")
        return _write_proof(
            out,
            _proof(
                status="not_run",
                checks=checks,
                bindings=bindings,
                reasons=reasons,
                case_results=case_results,
                oracle_facts=oracle_facts,
                attestation_summary=_attestation_summary(
                    required=attestation_required, mode="guest_record_integrity"
                ),
                backend=fallback_backend,
            ),
        )

    _check(
        checks,
        "guest_case_plan_recomputed",
        record.get("case_plan_sha256") == expected_plan_sha
        and record.get("case_plan") == expected_plan,
        expected_plan_sha[:16],
    )
    _check(
        checks,
        "guest_input_manifests_recomputed",
        record.get("input_manifest_sha256") == expected_manifests
        and isinstance(record.get("input_manifest_sha256"), dict),
        {k: v[:16] for k, v in expected_manifests.items()},
    )

    # Environment declarations (shared by attesting and test-double paths).
    env_ok = False
    snapshot_ok = False
    if isinstance(env, dict):
        sessions = env.get("sessions") or {}
        orig = sessions.get("original") or {}
        cand = sessions.get("candidate") or {}
        env_o = orig.get("environment") or {}
        env_c = cand.get("environment") or {}
        env_ok = (
            env.get("network_disabled") is True
            and env.get("credentials_isolated") is True
            and env.get("host_mounts") is False
            and env.get("process_isolation") == "cgroup_v2"
            and all(
                isinstance(env.get(k), str) and env.get(k)
                for k in ("image_digest", "kernel", "runtime", "runner_version")
            )
            and env_o.get("fresh_snapshot") is True
            and env_c.get("fresh_snapshot") is True
            and env_o.get("network_disabled") is True
            and env_c.get("network_disabled") is True
            and env_o.get("credentials_isolated") is True
            and env_c.get("credentials_isolated") is True
            and env_o.get("host_mounts") is False
            and env_c.get("host_mounts") is False
            and all(
                env_o.get(k) == env_c.get(k) == env.get(k)
                for k in ("image_digest", "kernel", "runtime", "runner_version")
            )
        )
        snapshot_ok = (
            isinstance(orig.get("snapshot_id"), str)
            and bool(orig.get("snapshot_id"))
            and isinstance(cand.get("snapshot_id"), str)
            and bool(cand.get("snapshot_id"))
            and orig.get("snapshot_id") != cand.get("snapshot_id")
        )
    _check(
        checks,
        "guest_environment_attested",
        env_ok,
        "fresh/network/credentials/host_mounts/shared env",
    )
    _check(
        checks, "guest_snapshots_independent", snapshot_ok, "original/candidate snapshot ids differ"
    )

    # Guest attestation: production/attesting backends must present an
    # authenticated, fresh, pinned-environment attestation bound to the record.
    backend_info = fallback_backend
    attestation_summary = _attestation_summary(
        required=attestation_required, mode="test_double_unattested"
    )
    record_has_attestation = (
        record.get("attestation") is not None
        or record.get("attestation_sha256") is not None
        or record.get("attestation_level") is not None
    )
    if attestation_required or record_has_attestation:
        expected_att_bindings = _expected_attestation_bindings(
            facts=facts,
            expected_plan_sha=expected_plan_sha,
            expected_manifests=expected_manifests,
            bindings=bindings,
        )
        verification = attestation_verify.verify_guest_attestation(
            record.get("attestation"),
            record=record,
            expected_bindings=expected_att_bindings,
            expected_environment=expected_guest_environment,
            key=attestation_key,
            expected_key_id=attestation_key_id,
            expected_trust_root=expected_trust_root,
            expected_attestation_level=expected_attestation_level,
            allowed_attestation_levels=allowed_attestation_levels,
            now=now,
            max_age_seconds=max_attestation_age_seconds,
        )
        checks.extend(verification["checks"])
        backend_errors: list[str] = []
        verifier = getattr(backend, "verify_attestation", None)
        if callable(verifier):
            try:
                verifier_errors = verifier(record.get("attestation"))
            except Exception as exc:  # noqa: BLE001 - fail closed
                backend_errors.append(f"backend_verify_error:{type(exc).__name__}")
            else:
                if isinstance(verifier_errors, list):
                    backend_errors.extend(str(item) for item in verifier_errors)
                else:
                    backend_errors.append("backend_verify_invalid_result")
        else:
            backend_errors.append("attestation_verifier_missing")
        _check(
            checks,
            "guest_attestation_backend_verified",
            not backend_errors,
            backend_errors[:6] if backend_errors else "backend.verify_attestation ok",
        )
        all_att_errors = list(
            dict.fromkeys(list(verification.get("errors") or []) + backend_errors)
        )
        backend_info = verification.get("backend") or fallback_backend
        attestation_summary = _attestation_summary(
            required=True,
            mode="production_attestation",
            verification=verification,
            extra_errors=backend_errors,
        )
        if all_att_errors:
            reasons.append("guest_attestation_untrusted")
            reasons.extend(f"attestation: {item}" for item in all_att_errors[:12])
            return _write_proof(
                out,
                _proof(
                    status="not_run",
                    checks=checks,
                    bindings=bindings,
                    reasons=reasons,
                    case_results=case_results,
                    oracle_facts=oracle_facts,
                    attestation_summary=attestation_summary,
                    backend=backend_info,
                ),
            )
        bindings["attestation_sha256"] = verification["attestation_sha256"]
        bindings["attestation_level"] = verification["attestation_level"]
        bindings["backend_id"] = backend_info.get("backend_id")

    # Observations: re-read, hash, structural and coverage checks.
    observations: dict[str, dict[str, Any]] = {}
    for side in ("original", "candidate"):
        obs_meta = record.get("observations", {}).get(side)
        if not isinstance(obs_meta, dict) or not obs_meta.get("path"):
            _check(checks, f"{side}_observations_integrity", False, "missing observation ref")
            continue
        obs_path = Path(obs_meta["path"])
        try:
            obs_bytes = obs_path.read_bytes()
            payload = json.loads(obs_bytes.decode("utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            _check(checks, f"{side}_observations_integrity", False, str(exc)[:160])
            continue
        _check(
            checks,
            f"{side}_observations_integrity",
            _sha256(obs_bytes) == obs_meta.get("sha256"),
            obs_meta.get("sha256", "")[:16],
        )
        obs_errors = _validate_observation_payload(payload, side=side, expected=facts)
        _check(checks, f"{side}_observations_structure", not obs_errors, obs_errors[:3])
        if isinstance(payload, dict):
            observations[side] = payload

    coverage_ok = False
    inputs_ok = False
    case_ids = facts["case_ids"]
    if len(observations) == 2:

        def by_id(payload: dict[str, Any]) -> dict[str, dict[str, Any]] | None:
            items = payload.get("cases")
            if not isinstance(items, list):
                return None
            mapping: dict[str, dict[str, Any]] = {}
            for item in items:
                if not isinstance(item, dict) or not isinstance(item.get("case_id"), str):
                    return None
                if item["case_id"] in mapping:
                    return None
                mapping[item["case_id"]] = item
            return mapping

        o_map = by_id(observations["original"])
        c_map = by_id(observations["candidate"])
        if o_map is not None and c_map is not None:
            coverage_ok = (
                set(o_map) == set(case_ids) == set(c_map)
                and len(o_map) == len(case_ids)
                and len(c_map) == len(case_ids)
            )
            inputs_ok = True
            for case_id in case_ids:
                plan = facts["plan"][case_id]
                for side_map in (o_map, c_map):
                    item = side_map.get(case_id) or {}
                    if (
                        item.get("argv_sha256") != plan["argv_sha256"]
                        or item.get("env_sha256") != plan["env_sha256"]
                        or item.get("stdin_sha256") != plan["stdin_sha256"]
                    ):
                        inputs_ok = False
    _check(checks, "observations_cover_frozen_case_set_exactly_once", coverage_ok, case_ids)
    _check(
        checks,
        "observations_match_frozen_input_hashes",
        inputs_ok,
        "argv/env/stdin hashes for both sides",
    )

    candidate_ok_overall = True
    if coverage_ok and len(observations) == 2:
        c_map = {item["case_id"]: item for item in observations["candidate"]["cases"]}
        o_map = {item["case_id"]: item for item in observations["original"]["cases"]}
        for case_id in case_ids:
            plan = facts["plan"][case_id]
            c_item = c_map[case_id]
            o_item = o_map[case_id]
            expected_exit = plan["expected_exit_code"]
            timed_out = c_item.get("timed_out")
            signal_name = c_item.get("signal")
            exit_code = c_item.get("exit_code")
            no_timeout = timed_out is False
            no_signal = signal_name is None and isinstance(exit_code, int) and exit_code >= 0
            exit_ok = exit_code == expected_exit
            passed = bool(no_timeout and no_signal and exit_ok)
            _check(
                checks, f"case:{case_id}:candidate_no_timeout", no_timeout, f"timed_out={timed_out}"
            )
            _check(
                checks, f"case:{case_id}:candidate_no_signal", no_signal, f"signal={signal_name}"
            )
            _check(
                checks,
                f"case:{case_id}:candidate_exit_code",
                exit_ok,
                f"expected={expected_exit} actual={exit_code}",
            )
            candidate_ok_overall = candidate_ok_overall and passed
            case_results.append(
                {
                    "case_id": case_id,
                    "expected_exit_code": expected_exit,
                    "candidate_exit_code": exit_code,
                    "candidate_signal": signal_name,
                    "candidate_timed_out": timed_out,
                    "original_exit_code": o_item.get("exit_code"),
                    "original_signal": o_item.get("signal"),
                    "original_timed_out": o_item.get("timed_out"),
                    "passed": passed,
                }
            )
    else:
        candidate_ok_overall = False
    _check(
        checks,
        "candidate_cases_satisfy_exit_code_oracle",
        candidate_ok_overall,
        f"cases={len(case_results)}",
    )

    failed = [item["id"] for item in checks if not item["passed"]]
    if failed:
        reasons.extend(f"check_failed:{item_id}" for item_id in failed)
    candidate_prefixes = ("case:",)
    candidate_check_ids = {
        "candidate_cases_satisfy_exit_code_oracle",
    }
    non_candidate_failed = [
        item_id
        for item_id in failed
        if item_id not in candidate_check_ids and not item_id.startswith(candidate_prefixes)
    ]
    candidate_only_failure = (
        bool(failed)
        and not non_candidate_failed
        and "candidate_cases_satisfy_exit_code_oracle" in failed
    )
    if not failed:
        status = "passed"
    elif candidate_only_failure:
        status = "failed"
    else:
        status = "not_run"
        reasons.append("guest_or_verifier_failure")
    return _write_proof(
        out,
        _proof(
            status=status,
            checks=checks,
            bindings=bindings,
            reasons=reasons,
            case_results=case_results,
            oracle_facts=oracle_facts,
            attestation_summary=attestation_summary,
            backend=backend_info,
        ),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="S1 verify-side behaviour proof")
    parser.add_argument("--context", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--candidate-sha256", required=True)
    parser.add_argument("--artifact-root", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--timeout", type=float, default=120.0)
    parser.add_argument("--case-timeout", type=float, default=2.0)
    args = parser.parse_args(argv)
    try:
        context = json.loads(args.context.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"status": "failed", "reasons": [f"context unreadable: {exc}"]}))
        return 1
    proof = run_s1_behaviour_check(
        context=context,
        candidate_path=args.candidate,
        candidate_sha256=args.candidate_sha256,
        artifact_root=args.artifact_root,
        out_dir=args.out_dir,
        timeout=args.timeout,
        case_timeout=args.case_timeout,
    )
    print(json.dumps(proof, indent=2, sort_keys=True))
    return 0 if proof["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
