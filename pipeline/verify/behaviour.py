"""M3 verify-side behaviour proof for S1 candidates (WS2b guest prerequisite).

@Public interface:
    run_s1_behaviour_check(*, context, candidate_path, candidate_sha256,
                           artifact_root, out_dir, timeout=120.0,
                           case_timeout=2.0) -> dict

Verify independently re-reads and re-validates the frozen inputs (binary,
contract, strategy, case raw artifacts, stdin, candidate) before asking the
guest layer (guest.s1_guest) to execute original and candidate in two fresh
attested snapshots. It then independently checks observation coverage, frozen
input bindings, guest environment attestation and the exit-code expectation for
every frozen case. Only then is a BehaviourProofV1 record written.

Declared oracle scope (exit-code-only):
  * every frozen case has exactly one original and one candidate observation;
  * the candidate must not time out and must not terminate by signal;
  * the candidate exit code must equal the frozen case expectation.exit_code;
  * the original observations must be present (their exit code is recorded but
    NOT used as a pass criterion; an invalid PoC may legitimately crash);
  * stdout/stderr raw bytes are recorded in observations but NOT judged because
    the S1 case expectations carry exit_code only. This is not a general
    stdout/stderr equivalence proof.
  * backend isolation attestation (fresh snapshots, network/credential
    isolation, no host mounts, same image/kernel/runtime/runner version) is
    required and verified; missing or contradictory attestations fail closed.

No caller-supplied proof provider or result is accepted. The guest backend is
resolved internally (monkeypatchable only as an internal helper in tests); when
no attested backend is configured the result is not_run with
guest_backend_unavailable, never passed.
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
from pathlib import Path, PurePosixPath
from typing import Any

import jsonschema

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import schemas.ws2b0_semantics as wsem  # noqa: E402
from guest import s1_guest  # noqa: E402
from pipeline.verify.elf64 import ELF64, ELFError  # noqa: E402

CHECKER_ID = "behaviour@ws2b-verify-1"
PROOF_SCHEMA_VERSION = "BehaviourProofV1"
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
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)


def _sha_obj(value: object) -> str:
    return _sha256(_canonical_json(value).encode("utf-8"))


def _check(checks: list[dict[str, Any]], check_id: str, passed: bool,
           evidence: Any = "") -> bool:
    checks.append({"id": check_id, "passed": bool(passed), "evidence": evidence})
    return bool(passed)


def _validate_schema(doc: Any, schema_path: Path, label: str) -> list[str]:
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    errors = sorted(jsonschema.Draft202012Validator(schema).iter_errors(doc),
                    key=lambda e: list(e.path))
    return [f"{label} at {'.'.join(str(p) for p in e.path) or '<root>'}: {e.message}"
            for e in errors]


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


def _validate_inputs(
    *, context: Any, candidate_path: str | Path | None,
    candidate_sha256: str | None, artifact_root: str | Path,
    out_dir: str | Path,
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
    if context.get("strategy") is None:
        raise _Invalid("S1 behaviour proof requires a frozen strategy artifact")
    root = Path(artifact_root)

    binary = _load_artifact(
        root, ref=context["binary"]["artifact_ref"], sha=context["binary"]["sha256"],
        size=context["binary"]["size"], label="binary")
    try:
        ELF64.from_bytes(binary, source="<original>")
    except (ELFError, ValueError) as exc:
        raise _Invalid(f"original binary ELF invalid: {exc}") from exc

    contract_bytes = _load_artifact(
        root, ref=context["contract"]["artifact_ref"], sha=context["contract"]["sha256"],
        size=context["contract"]["size"], label="contract")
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
    if any(contract[key] != context["contract"][key]
           for key in ("contract_id", "defect_class", "binary_sha256", "case_set_sha256")):
        raise _Invalid("loaded contract summary does not match context")
    if contract["binary_sha256"] != context["binary"]["sha256"]:
        raise _Invalid("contract binary_sha256 does not match context binary")
    if contract["case_set_sha256"] != context["cases"]["case_set_sha256"]:
        raise _Invalid("contract case_set_sha256 does not match context case-set")

    strategy_bytes = _load_artifact(
        root, ref=context["strategy"]["artifact_ref"], sha=context["strategy"]["sha256"],
        size=context["strategy"]["size"], label="strategy")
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
    if not any(candidate_resolved.is_relative_to(root)
               for root in controlled_roots):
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
            root, ref=record["raw_artifact"]["artifact_ref"],
            sha=record["raw_artifact"]["sha256"], size=record["raw_artifact"]["size"],
            label=f"case {case_id} raw_artifact")
        inp = record["input"]
        stdin_sha = inp.get("stdin_sha256")
        if inp.get("stdin_artifact_ref") is not None:
            _load_artifact(
                root, ref=inp["stdin_artifact_ref"], sha=stdin_sha,
                size=inp.get("stdin_size"), label=f"case {case_id} stdin")
        elif stdin_sha is not None or inp.get("stdin_size") is not None:
            raise _Invalid(f"case {case_id}: stdin hash/size without ref")
        stdin_path = (
            f"stdin/stdin-{len(plan)}.bin" if inp.get("stdin_artifact_ref") is not None
            else None)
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
    """Resolve the platform disposable guest backend.

    No attested production backend is bundled in this slice. Tests may
    monkeypatch this internal helper with a test-double GuestBackend; production
    returns None and the behaviour result is not_run (never passed).
    """
    return None


def _scope() -> dict[str, Any]:
    return {
        "oracle": "candidate_exit_code_only",
        "checks_candidate_exit_code": True,
        "rejects_candidate_timeout": True,
        "rejects_candidate_signal": True,
        "checks_candidate_stdout": False,
        "checks_candidate_stderr": False,
        "checks_original_exit_code": False,
        "requires_original_observations": True,
        "requires_frozen_case_set_coverage": True,
        "requires_attested_fresh_guest_snapshots": True,
        "guest_input_manifest_file_sha256": "diagnostic_only_not_independently_verified",
        "general_equivalence": False,
        "note": ("Behaviour proof covers candidate exit-code expectations for the frozen "
                 "case-set in two attested fresh guest snapshots; stdout/stderr raw bytes "
                 "are recorded but NOT judged because case expectations carry exit_code only."),
    }


def _empty_bindings() -> dict[str, Any]:
    return {
        "context_sha256": None,
        "binary_sha256": None,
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
    }


def _proof(
    *, status: str, checks: list[dict[str, Any]], bindings: dict[str, Any],
    reasons: list[str], case_results: list[dict[str, Any]],
) -> dict[str, Any]:
    failed = [item["id"] for item in checks if not item["passed"]]
    return {
        "schema_version": PROOF_SCHEMA_VERSION,
        "checker": CHECKER_ID,
        "status": status,
        "scope": _scope(),
        "bindings": bindings,
        "checks": checks,
        "failed": failed,
        "reasons": list(dict.fromkeys(reasons)),
        "case_results": case_results,
    }


def _write_proof(out_dir: Path, proof: dict[str, Any]) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "behaviour-proof.json").write_text(
        json.dumps(proof, indent=2, sort_keys=True) + "\n", encoding="utf-8")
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
    payload: Any, *, side: str, expected: dict[str, Any],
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


def run_s1_behaviour_check(
    *,
    context: dict[str, Any],
    candidate_path: str | Path | None,
    candidate_sha256: str | None,
    artifact_root: str | Path,
    out_dir: str | Path,
    timeout: float = 120.0,
    case_timeout: float = 2.0,
) -> dict[str, Any]:
    """Produce an independent exit-code-scope BehaviourProofV1 record."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    checks: list[dict[str, Any]] = []
    reasons: list[str] = []
    bindings = _empty_bindings()
    case_results: list[dict[str, Any]] = []
    try:
        facts = _validate_inputs(
            context=context, candidate_path=candidate_path,
            candidate_sha256=candidate_sha256, artifact_root=artifact_root,
            out_dir=out)
    except _Missing as exc:
        reasons.append(f"input_missing: {exc}")
        return _write_proof(out, _proof(
            status="not_run", checks=checks, bindings=bindings,
            reasons=reasons, case_results=case_results))
    except _Unsupported as exc:
        reasons.append(f"unsupported_expectation: {exc}")
        return _write_proof(out, _proof(
            status="not_run", checks=checks, bindings=bindings,
            reasons=reasons, case_results=case_results))
    except _Invalid as exc:
        _check(checks, "inputs_independently_validated", False, str(exc)[:200])
        reasons.append(f"input_invalid: {exc}")
        return _write_proof(out, _proof(
            status="failed", checks=checks, bindings=bindings,
            reasons=reasons, case_results=case_results))
    _check(checks, "inputs_independently_validated", True,
           f"cases={len(facts['case_ids'])}")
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
    for side, side_sha in (("original", facts["binary_sha256"]),
                           ("candidate", facts["candidate_sha256"])):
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
    bindings.update({
        "context_sha256": facts["context_sha256"],
        "binary_sha256": facts["binary_sha256"],
        "contract_sha256": facts["contract_sha256"],
        "case_set_sha256": facts["case_set_sha256"],
        "strategy_sha256": facts["strategy_sha256"],
        "candidate_sha256": facts["candidate_sha256"],
        "case_plan_sha256": expected_plan_sha,
        "input_manifest_sha256": expected_manifests,
        "runner_script_sha256": _sha256(RUNNER_SCRIPT.read_bytes()),
    })
    backend = _resolve_backend()
    if backend is None:
        reasons.append("guest_backend_unavailable")
        return _write_proof(out, _proof(
            status="not_run", checks=checks, bindings=bindings,
            reasons=reasons, case_results=case_results))

    guest_out = out / "guest"
    try:
        record = s1_guest.run_s1_observations(
            context=context, candidate_path=candidate_path,
            candidate_sha256=candidate_sha256, artifact_root=artifact_root,
            out_dir=guest_out, backend=backend, timeout=timeout,
            case_timeout=case_timeout)
    except s1_guest.S1GuestError as exc:
        if exc.code == "backend_unavailable":
            reasons.append(f"guest_backend_unavailable: {exc.detail}")
            return _write_proof(out, _proof(
                status="not_run", checks=checks, bindings=bindings,
                reasons=reasons, case_results=case_results))
        _check(checks, "guest_execution_completed", False,
               f"{exc.code}: {exc.detail}"[:200])
        reasons.append(f"guest_error: {exc.code}")
        return _write_proof(out, _proof(
            status="failed", checks=checks, bindings=bindings,
            reasons=reasons, case_results=case_results))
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
        return _write_proof(out, _proof(
            status="failed", checks=checks, bindings=bindings,
            reasons=reasons, case_results=case_results))
    if parsed_record != record:
        _check(checks, "guest_record_integrity", False, "record file != returned record")
        reasons.append("guest_record_mismatch")
        return _write_proof(out, _proof(
            status="failed", checks=checks, bindings=bindings,
            reasons=reasons, case_results=case_results))
    bindings["guest_record_sha256"] = record_sha
    env = record.get("environment")
    env_sha = env.get("sha256") if isinstance(env, dict) else None
    if isinstance(env, dict) and "sessions" in env:
        env_sha = _sha_obj(env)
    _check(checks, "guest_record_integrity",
           isinstance(env, dict) and env_sha == record.get("environment_sha256")
           and record.get("context_sha256") == facts["context_sha256"]
           and record.get("binary_sha256") == facts["binary_sha256"]
           and record.get("candidate_sha256") == facts["candidate_sha256"]
           and record.get("runner_script_sha256") == bindings["runner_script_sha256"]
           and record.get("host_executed") is False
           and record.get("defines_verdict") is False
           and record.get("verdict") is None,
           "bindings/isolation declaration")
    if isinstance(env, dict):
        bindings["environment_sha256"] = record.get("environment_sha256")
    for side in ("original", "candidate"):
        obs = record.get("observations", {}).get(side) if isinstance(record, dict) else None
        if isinstance(obs, dict):
            bindings[f"{side}_observations_sha256"] = obs.get("sha256")

    # Environment attestation re-checked independently from the record.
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
            and all(isinstance(env.get(k), str) and env.get(k)
                    for k in ("image_digest", "kernel", "runtime", "runner_version"))
            and env_o.get("fresh_snapshot") is True
            and env_c.get("fresh_snapshot") is True
            and env_o.get("network_disabled") is True
            and env_c.get("network_disabled") is True
            and env_o.get("credentials_isolated") is True
            and env_c.get("credentials_isolated") is True
            and env_o.get("host_mounts") is False
            and env_c.get("host_mounts") is False
            and all(env_o.get(k) == env_c.get(k) == env.get(k)
                    for k in ("image_digest", "kernel", "runtime", "runner_version"))
        )
        snapshot_ok = (
            isinstance(orig.get("snapshot_id"), str) and bool(orig.get("snapshot_id"))
            and isinstance(cand.get("snapshot_id"), str) and bool(cand.get("snapshot_id"))
            and orig.get("snapshot_id") != cand.get("snapshot_id"))
    _check(checks, "guest_environment_attested", env_ok,
           "fresh/network/credentials/host_mounts/shared env")
    _check(checks, "guest_snapshots_independent", snapshot_ok,
           "original/candidate snapshot ids differ")

    _check(checks, "guest_case_plan_recomputed",
           record.get("case_plan_sha256") == expected_plan_sha
           and record.get("case_plan") == expected_plan,
           expected_plan_sha[:16])
    _check(checks, "guest_input_manifests_recomputed",
           record.get("input_manifest_sha256") == expected_manifests
           and isinstance(record.get("input_manifest_sha256"), dict),
           {k: v[:16] for k, v in expected_manifests.items()})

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
        _check(checks, f"{side}_observations_integrity",
               _sha256(obs_bytes) == obs_meta.get("sha256"), obs_meta.get("sha256", "")[:16])
        obs_errors = _validate_observation_payload(
            payload, side=side, expected=facts)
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
            coverage_ok = (set(o_map) == set(case_ids) == set(c_map)
                           and len(o_map) == len(case_ids) and len(c_map) == len(case_ids))
            inputs_ok = True
            for case_id in case_ids:
                plan = facts["plan"][case_id]
                for side_map in (o_map, c_map):
                    item = side_map.get(case_id) or {}
                    if (item.get("argv_sha256") != plan["argv_sha256"]
                            or item.get("env_sha256") != plan["env_sha256"]
                            or item.get("stdin_sha256") != plan["stdin_sha256"]):
                        inputs_ok = False
    _check(checks, "observations_cover_frozen_case_set_exactly_once", coverage_ok, case_ids)
    _check(checks, "observations_match_frozen_input_hashes", inputs_ok,
           "argv/env/stdin hashes for both sides")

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
            _check(checks, f"case:{case_id}:candidate_no_timeout", no_timeout,
                   f"timed_out={timed_out}")
            _check(checks, f"case:{case_id}:candidate_no_signal", no_signal,
                   f"signal={signal_name}")
            _check(checks, f"case:{case_id}:candidate_exit_code", exit_ok,
                   f"expected={expected_exit} actual={exit_code}")
            candidate_ok_overall = candidate_ok_overall and passed
            case_results.append({
                "case_id": case_id,
                "expected_exit_code": expected_exit,
                "candidate_exit_code": exit_code,
                "candidate_signal": signal_name,
                "candidate_timed_out": timed_out,
                "original_exit_code": o_item.get("exit_code"),
                "original_signal": o_item.get("signal"),
                "original_timed_out": o_item.get("timed_out"),
                "passed": passed,
            })
    else:
        candidate_ok_overall = False
    _check(checks, "candidate_cases_satisfy_exit_code_oracle", candidate_ok_overall,
           f"cases={len(case_results)}")

    failed = [item["id"] for item in checks if not item["passed"]]
    if failed:
        reasons.extend(f"check_failed:{item_id}" for item_id in failed)
    status = "passed" if not failed else "failed"
    return _write_proof(out, _proof(
        status=status, checks=checks, bindings=bindings,
        reasons=reasons, case_results=case_results))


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
        context=context, candidate_path=args.candidate,
        candidate_sha256=args.candidate_sha256, artifact_root=args.artifact_root,
        out_dir=args.out_dir, timeout=args.timeout, case_timeout=args.case_timeout)
    print(json.dumps(proof, indent=2, sort_keys=True))
    return 0 if proof["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
