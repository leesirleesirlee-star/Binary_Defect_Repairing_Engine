"""Generic S1 guest observation runner (module:guest, WS2b guest prerequisite).

This module orchestrates a *disposable guest backend* to execute the frozen S1
case-set twice: once with the original binary and once with the candidate. It
records raw observations, environment attestations and input hashes only. It
never compares original vs candidate, never evaluates expectations and never
produces a verdict; the M3 verifier is responsible for oracle judgement and the
behaviour proof.

Isolation contract (attested by the backend for each session):
  * fresh_snapshot is True and the original/candidate snapshot ids differ;
    each side starts from a clean snapshot of the same image_digest;
  * network_disabled is True and credentials_isolated is True;
  * host_mounts is False;
  * the shared environment fields (image_digest, kernel, runtime,
    runner_version) are identical for both sides.

The legacy WSL2 driver (guest/live_guest.py) does not attest snapshot reset,
network or credential isolation, so it is not an S1 disposable backend. A
production execution backend must implement GuestBackend and provide the
attestation; missing or contradictory attestations fail closed before any
observation is accepted.

Inside the guest, guest/run_cases.py --s1-input executes each case with
execve-style argv (no shell), raw stdin bytes from a copied file, and an
explicit per-case environment (no host environment inheritance). stdout/stderr
are base64-encoded so observations are byte-exact.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
import uuid
from pathlib import Path, PurePosixPath
from typing import Any, Protocol

import jsonschema

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import schemas.ws2b0_semantics as wsem  # noqa: E402
from guest import attestation as guest_attestation  # noqa: E402

CONTEXT_SCHEMA_PATH = ROOT / "schemas/S1InputContextV1.schema.json"
ARTIFACT_PREFIX = "var/artifacts/sha256/"
SHARED_ENV_FIELDS = ("image_digest", "kernel", "runtime", "runner_version", "process_isolation")
REQUIRED_PROCESS_ISOLATION = "cgroup_v2"
TRUE_ATTESTATIONS = ("fresh_snapshot", "network_disabled", "credentials_isolated")
FALSE_ATTESTATIONS = ("host_mounts",)
RUNNER_SCRIPT = Path(__file__).with_name("run_cases.py")


class S1GuestError(Exception):
    """A guest orchestration failure; callers must not turn this into passed."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


class GuestCommandResult(Protocol):
    """Return value of GuestSession.run (argv-only, no shell)."""

    returncode: int
    stdout: str
    stderr: str


class GuestSession(Protocol):
    """One fresh disposable guest session."""

    snapshot_id: str
    environment: dict[str, Any]

    def copy_in(self, source: Path, destination: str) -> None: ...

    def run(self, argv: list[str], *, timeout: float) -> Any: ...

    def copy_out(self, source: str, destination: Path) -> None: ...

    def close(self) -> None: ...


class GuestBackend(Protocol):
    """Platform adapter that provisions fresh disposable guest sessions."""

    def provision(self, *, side: str) -> GuestSession: ...


class AttestingGuestBackend(GuestBackend, Protocol):
    """Optional production extension: orchestrator-created GuestAttestationV1.

    A backend implementing these two methods has its attestation built after
    both sides complete and after both sessions confirmed teardown; s1_guest
    validates the structure, the backend's HMAC authentication and every
    binding against S1GuestRecordV1 before attaching `attestation`,
    `attestation_sha256` and `attestation_level` to the record. Backends
    without this hook (test doubles / orchestration tests) remain supported
    but never produce a production-attested record.
    """

    def build_attestation(self, context: dict[str, Any]) -> dict[str, Any]: ...

    def verify_attestation(self, attestation: dict[str, Any]) -> list[str]: ...


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json(value: object) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def _sha_obj(value: object) -> str:
    return _sha256(_canonical_json(value).encode("utf-8"))


def _check_elf64_bytes(data: bytes, label: str) -> None:
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise S1GuestError("input_invalid", f"{label} is not an ELF file")
    if data[4] != 2 or data[5] != 1:
        raise S1GuestError("input_invalid", f"{label} is not little-endian ELF64")
    if int.from_bytes(data[18:20], "little") != 62:
        raise S1GuestError("input_invalid", f"{label} is not EM_X86_64")
    if int.from_bytes(data[16:18], "little") != 2:
        raise S1GuestError("input_invalid", f"{label} is not ET_EXEC")


def _validate_context(context: Any) -> dict[str, Any]:
    if not isinstance(context, dict):
        raise S1GuestError("input_invalid", "context must be a JSON object")
    schema = json.loads(CONTEXT_SCHEMA_PATH.read_text(encoding="utf-8"))
    errors = sorted(
        jsonschema.Draft202012Validator(schema).iter_errors(context), key=lambda e: list(e.path)
    )
    if errors:
        first = errors[0]
        where = ".".join(str(p) for p in first.path) or "<root>"
        raise S1GuestError("input_invalid", f"context schema violation at {where}: {first.message}")
    semantic = wsem.validate_input_context_semantics(context)
    if semantic:
        raise S1GuestError("input_invalid", "context semantic violation: " + "; ".join(semantic))
    if context.get("strategy") is None:
        raise S1GuestError(
            "input_invalid", "S1 guest execution requires a frozen strategy artifact"
        )
    return context


def _load_artifact(
    root: Path,
    *,
    ref: Any,
    sha: Any,
    size: Any,
    label: str,
) -> bytes:
    """Independently load a content-addressed artifact with full path checks."""
    if not isinstance(ref, str) or not isinstance(sha, str) or len(sha) != 64:
        raise S1GuestError("input_integrity", f"{label}: artifact_ref/sha256 is malformed")
    if any(c not in "0123456789abcdef" for c in sha):
        raise S1GuestError("input_integrity", f"{label}: sha256 is not lowercase hex")
    if ref != ARTIFACT_PREFIX + sha:
        raise S1GuestError(
            "input_integrity", f"{label}: artifact_ref must be {ARTIFACT_PREFIX}<sha256>"
        )
    parts = PurePosixPath(ref).parts
    if parts != ("var", "artifacts", "sha256", sha):
        raise S1GuestError("input_integrity", f"{label}: unexpected artifact_ref shape")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise S1GuestError("input_integrity", f"{label}: declared size is invalid")
    base = Path(root).resolve()
    current = base
    for part in ("var", "artifacts", "sha256", sha):
        current = current / part
        if current.is_symlink():
            raise S1GuestError(
                "input_integrity", f"{label}: artifact path contains a symlink ({part})"
            )
    try:
        resolved = current.resolve(strict=True)
    except OSError as exc:
        raise S1GuestError("input_integrity", f"{label}: artifact is missing") from exc
    expected = base.joinpath("var", "artifacts", "sha256", sha)
    if resolved != expected or not resolved.is_relative_to(base):
        raise S1GuestError("input_integrity", f"{label}: artifact escapes artifact_root")
    if not resolved.is_file():
        raise S1GuestError("input_integrity", f"{label}: artifact is not a regular file")
    data = resolved.read_bytes()
    if len(data) != size:
        raise S1GuestError(
            "input_integrity", f"{label}: actual size {len(data)} != declared size {size}"
        )
    if _sha256(data) != sha:
        raise S1GuestError("input_integrity", f"{label}: actual SHA-256 != declared sha256")
    return data


def _validate_session_attestation(session: Any, side: str) -> dict[str, Any]:
    env = getattr(session, "environment", None)
    snapshot_id = getattr(session, "snapshot_id", None)
    if not isinstance(env, dict):
        raise S1GuestError("isolation_unattested", f"{side}: session environment is missing")
    if not isinstance(snapshot_id, str) or not snapshot_id:
        raise S1GuestError("isolation_unattested", f"{side}: snapshot_id is missing")
    if env.get("snapshot_id") is not None and env.get("snapshot_id") != snapshot_id:
        raise S1GuestError("isolation_unattested", f"{side}: snapshot_id mismatch")
    for field in SHARED_ENV_FIELDS:
        if not isinstance(env.get(field), str) or not env[field]:
            raise S1GuestError("isolation_unattested", f"{side}: environment.{field} is missing")
    if env.get("process_isolation") != REQUIRED_PROCESS_ISOLATION:
        raise S1GuestError(
            "isolation_unattested",
            f"{side}: environment.process_isolation must be {REQUIRED_PROCESS_ISOLATION}",
        )
    for field in TRUE_ATTESTATIONS:
        if env.get(field) is not True:
            raise S1GuestError("isolation_unattested", f"{side}: environment.{field} must be true")
    for field in FALSE_ATTESTATIONS:
        if env.get(field) is not False:
            raise S1GuestError("isolation_unattested", f"{side}: environment.{field} must be false")
    work_root = getattr(session, "guest_work_root", None)
    if work_root is not None and (
        not isinstance(work_root, str)
        or not work_root.startswith("/")
        or ".." in work_root.split("/")
        or work_root == "/"
    ):
        raise S1GuestError("isolation_unattested", f"{side}: session guest_work_root is unsafe")
    return dict(env)


def _prepare_inputs(
    context: dict[str, Any],
    *,
    candidate_path: Path,
    candidate_sha256: str,
    artifact_root: Path,
) -> tuple[bytes, bytes, dict[str, Any], list[dict[str, Any]]]:
    """Validate binary/candidate/case artifacts and build the common case plan."""
    binary_sha = context["binary"]["sha256"]
    binary = _load_artifact(
        artifact_root,
        ref=context["binary"]["artifact_ref"],
        sha=binary_sha,
        size=context["binary"]["size"],
        label="binary",
    )
    _check_elf64_bytes(binary, "binary")
    if not isinstance(candidate_sha256, str) or len(candidate_sha256) != 64:
        raise S1GuestError("input_integrity", "candidate_sha256 is malformed")
    if not candidate_path.is_file():
        raise S1GuestError("input_integrity", "candidate file is missing")
    candidate = candidate_path.read_bytes()
    if _sha256(candidate) != candidate_sha256:
        raise S1GuestError(
            "input_integrity", "candidate actual SHA-256 != expected candidate_sha256"
        )
    _check_elf64_bytes(candidate, "candidate")
    cases = context["cases"]["records"]
    plan: list[dict[str, Any]] = []
    for index, record in enumerate(cases):
        case_id = record["case_id"]
        raw = _load_artifact(
            artifact_root,
            ref=record["raw_artifact"]["artifact_ref"],
            sha=record["raw_artifact"]["sha256"],
            size=record["raw_artifact"]["size"],
            label=f"case {case_id} raw_artifact",
        )
        inp = record["input"]
        stdin_bytes: bytes | None = None
        stdin_sha = inp.get("stdin_sha256")
        if inp.get("stdin_artifact_ref") is not None:
            stdin_bytes = _load_artifact(
                artifact_root,
                ref=inp["stdin_artifact_ref"],
                sha=stdin_sha,
                size=inp.get("stdin_size"),
                label=f"case {case_id} stdin",
            )
        elif stdin_sha is not None or inp.get("stdin_size") is not None:
            raise S1GuestError("input_integrity", f"case {case_id}: stdin hash/size without ref")
        plan.append(
            {
                "case_id": case_id,
                "argv": list(inp["argv"]),
                "env": dict(inp["env"]),
                "raw_artifact_sha256": _sha256(raw),
                "stdin_bytes": stdin_bytes,
                "stdin_sha256": stdin_sha,
                "stdin_file": f"stdin/stdin-{index}.bin" if stdin_bytes is not None else None,
            }
        )
    return binary, candidate, {"binary_sha256": binary_sha}, plan


def _case_plan_summary(plan: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "case_id": case["case_id"],
            "argv_sha256": _sha_obj(case["argv"]),
            "env_sha256": _sha_obj(case["env"]),
            "stdin_sha256": case["stdin_sha256"],
            "stdin_file": case["stdin_file"],
            "raw_artifact_sha256": case["raw_artifact_sha256"],
        }
        for case in plan
    ]


def _write_side_input(
    staging: Path,
    side: str,
    *,
    context_sha: str,
    binary_sha: str,
    case_plan_sha: str,
    plan: list[dict[str, Any]],
    case_timeout: float,
) -> Path:
    side_dir = staging / side
    side_dir.mkdir(parents=True, exist_ok=True)
    manifest_cases = []
    for case in plan:
        if case["stdin_file"] is not None:
            stdin_path = side_dir / case["stdin_file"]
            stdin_path.parent.mkdir(parents=True, exist_ok=True)
            stdin_path.write_bytes(case["stdin_bytes"])
        manifest_cases.append(
            {
                "case_id": case["case_id"],
                "argv": case["argv"],
                "env": case["env"],
                "stdin_path": case["stdin_file"],
                "stdin_sha256": case["stdin_sha256"],
                "raw_artifact_sha256": case["raw_artifact_sha256"],
            }
        )
    manifest = {
        "schema_version": "S1GuestInputV1",
        "side": side,
        "context_sha256": context_sha,
        "binary_sha256": binary_sha,
        "case_plan_sha256": case_plan_sha,
        "case_timeout_seconds": case_timeout,
        "cases": manifest_cases,
    }
    path = side_dir / "guest-input.json"
    path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path, manifest


def _run_side(
    *,
    side: str,
    binary: bytes,
    context_sha: str,
    binary_sha: str,
    plan: list[dict[str, Any]],
    case_plan_sha: str,
    backend: GuestBackend,
    out_dir: Path,
    staging: Path,
    timeout: float,
    case_timeout: float,
) -> dict[str, Any]:
    manifest_path, manifest_object = _write_side_input(
        staging,
        side,
        context_sha=context_sha,
        binary_sha=binary_sha,
        case_plan_sha=case_plan_sha,
        plan=plan,
        case_timeout=case_timeout,
    )
    side_dir = manifest_path.parent
    binary_path = side_dir / "vuln.elf"
    binary_path.write_bytes(binary)
    try:
        session = backend.provision(side=side)
    except S1GuestError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise S1GuestError("backend_unavailable", f"{side}: provision failed: {exc}") from exc
    work_root = getattr(session, "guest_work_root", None) or "/tmp"
    guest_dir = str(work_root).rstrip("/") + "/s1-guest-" + uuid.uuid4().hex
    outcome: dict[str, Any] | None = None
    primary_error: BaseException | None = None
    try:
        env = _validate_session_attestation(session, side)
        snapshot_id = session.snapshot_id
        try:
            session.copy_in(binary_path, f"{guest_dir}/vuln.elf")
            session.copy_in(RUNNER_SCRIPT, f"{guest_dir}/run_cases.py")
            session.copy_in(manifest_path, f"{guest_dir}/guest-input.json")
            for case in plan:
                if case["stdin_file"] is not None:
                    session.copy_in(
                        side_dir / case["stdin_file"], f"{guest_dir}/{case['stdin_file']}"
                    )
            result = session.run(
                [
                    "python3",
                    f"{guest_dir}/run_cases.py",
                    "--s1-input",
                    f"{guest_dir}/guest-input.json",
                    "--elf",
                    f"{guest_dir}/vuln.elf",
                    "--out",
                    f"{guest_dir}/observations.json",
                    "--timeout",
                    str(case_timeout),
                ],
                timeout=timeout,
            )
        except S1GuestError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise S1GuestError("guest_failure", f"{side}: guest run failed: {exc}") from exc
        if getattr(result, "returncode", None) != 0:
            detail = (
                getattr(result, "stderr", "")
                or getattr(result, "stdout", "")
                or "guest runner failed"
            )
            raise S1GuestError("guest_command_failed", f"{side}: {str(detail).strip()[:300]}")
        observations_path = out_dir / f"observations-{side}.json"
        try:
            session.copy_out(f"{guest_dir}/observations.json", observations_path)
        except S1GuestError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise S1GuestError("guest_failure", f"{side}: copy_out failed: {exc}") from exc
        try:
            payload = json.loads(observations_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise S1GuestError(
                "guest_observations_invalid", f"{side}: invalid observations JSON: {exc}"
            ) from exc
        expected_ids = [case["case_id"] for case in plan]
        observed_ids = (
            [item.get("case_id") for item in payload.get("cases", []) if isinstance(item, dict)]
            if isinstance(payload, dict)
            else []
        )
        valid = (
            isinstance(payload, dict)
            and payload.get("schema_version") == "S1GuestObservationsV1"
            and payload.get("side") == side
            and payload.get("context_sha256") == context_sha
            and isinstance(payload.get("binary"), dict)
            and payload["binary"].get("sha256") == binary_sha
            and observed_ids == expected_ids
            and len({str(item) for item in observed_ids}) == len(observed_ids)
        )
        if not valid:
            raise S1GuestError(
                "guest_observations_invalid",
                f"{side}: observation coverage/binding does not match the frozen case plan",
            )
        outcome = {
            "observations_path": observations_path,
            "observations_sha256": _sha256(observations_path.read_bytes()),
            "environment": env,
            "snapshot_id": snapshot_id,
            "input_manifest": manifest_object,
            "input_manifest_sha256": _sha_obj(manifest_object),
            "input_manifest_file_sha256": _sha256(manifest_path.read_bytes()),
        }
    except BaseException as exc:  # noqa: BLE001 - preserve primary error, still close
        primary_error = exc
    close_error: BaseException | None = None
    try:
        session.close()
    except BaseException as exc:  # noqa: BLE001 - cleanup uncertainty is fail-closed
        close_error = exc
    if primary_error is not None:
        # The primary failure already fails closed; never turn it into a pass.
        raise primary_error
    if close_error is not None:
        if isinstance(close_error, S1GuestError):
            code = close_error.code or "cleanup_unconfirmed"
            raise S1GuestError(
                code, f"{side}: session teardown not confirmed: {close_error.detail}"[:300]
            ) from close_error
        raise S1GuestError(
            "cleanup_unconfirmed",
            f"{side}: session teardown not confirmed: {type(close_error).__name__}: "
            f"{str(close_error)[:200]}",
        ) from close_error
    assert outcome is not None
    teardown = getattr(session, "teardown", None)
    outcome["teardown"] = dict(teardown) if isinstance(teardown, dict) else None
    return outcome


def run_s1_observations(
    *,
    context: dict[str, Any],
    candidate_path: str | Path,
    candidate_sha256: str,
    artifact_root: str | Path,
    out_dir: str | Path,
    backend: GuestBackend,
    timeout: float = 120.0,
    case_timeout: float = 2.0,
) -> dict[str, Any]:
    """Run original + candidate in two fresh guest snapshots; emit raw evidence.

    Returns an S1GuestRecordV1 dict. Never evaluates cases, never produces a
    verdict and never sets any passed/failed field.
    """
    context = _validate_context(context)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    # A stale record from a previous run in the same directory must never
    # survive a failed or uncertain new run.
    record_path = out / "s1-guest-record.json"
    if record_path.exists() or record_path.is_symlink():
        try:
            record_path.unlink()
        except OSError as exc:
            raise S1GuestError(
                "input_integrity", "existing guest record could not be cleared"
            ) from exc
    staging = out / "s1-guest-input"
    artifact_root_path = Path(artifact_root)
    candidate = Path(candidate_path)
    binary, candidate_bytes, _, plan = _prepare_inputs(
        context,
        candidate_path=candidate,
        candidate_sha256=candidate_sha256,
        artifact_root=artifact_root_path,
    )
    ctx_sha = wsem.context_sha(context)
    binary_sha = _sha256(binary)
    case_plan_sha = _sha_obj(_case_plan_summary(plan))

    original = _run_side(
        side="original",
        binary=binary,
        context_sha=ctx_sha,
        binary_sha=binary_sha,
        plan=plan,
        case_plan_sha=case_plan_sha,
        backend=backend,
        out_dir=out,
        staging=staging,
        timeout=timeout,
        case_timeout=case_timeout,
    )
    candidate_result = _run_side(
        side="candidate",
        binary=candidate_bytes,
        context_sha=ctx_sha,
        binary_sha=candidate_sha256,
        plan=plan,
        case_plan_sha=case_plan_sha,
        backend=backend,
        out_dir=out,
        staging=staging,
        timeout=timeout,
        case_timeout=case_timeout,
    )

    if original["snapshot_id"] == candidate_result["snapshot_id"]:
        raise S1GuestError(
            "snapshot_reused", "original and candidate must run in independent fresh snapshots"
        )
    env_o = original["environment"]
    env_c = candidate_result["environment"]
    if any(env_o.get(field) != env_c.get(field) for field in SHARED_ENV_FIELDS):
        raise S1GuestError(
            "environment_mismatch",
            "original and candidate guest environments differ in shared fields",
        )
    if env_o.get("fresh_snapshot") is not True or env_c.get("fresh_snapshot") is not True:
        raise S1GuestError(
            "isolation_unattested", "shared environment lacks fresh_snapshot attestation"
        )

    environment_record = {
        "image_digest": env_o["image_digest"],
        "kernel": env_o["kernel"],
        "runtime": env_o["runtime"],
        "runner_version": env_o["runner_version"],
        "process_isolation": REQUIRED_PROCESS_ISOLATION,
        "network_disabled": True,
        "credentials_isolated": True,
        "host_mounts": False,
        "sessions": {
            "original": {"snapshot_id": original["snapshot_id"], "environment": env_o},
            "candidate": {"snapshot_id": candidate_result["snapshot_id"], "environment": env_c},
        },
    }
    environment_sha = _sha_obj(environment_record)
    record = {
        "schema_version": "S1GuestRecordV1",
        "context_sha256": ctx_sha,
        "case_plan": _case_plan_summary(plan),
        "case_plan_sha256": case_plan_sha,
        "binary_sha256": binary_sha,
        "candidate_sha256": candidate_sha256,
        "runner_script_sha256": _sha256(RUNNER_SCRIPT.read_bytes()),
        "input_manifest_sha256": {
            "original": original["input_manifest_sha256"],
            "candidate": candidate_result["input_manifest_sha256"],
        },
        "input_manifest_file_sha256": {
            "original": original["input_manifest_file_sha256"],
            "candidate": candidate_result["input_manifest_file_sha256"],
        },
        "observations": {
            "original": {
                "path": str(original["observations_path"]),
                "sha256": original["observations_sha256"],
            },
            "candidate": {
                "path": str(candidate_result["observations_path"]),
                "sha256": candidate_result["observations_sha256"],
            },
        },
        "environment": environment_record,
        "environment_sha256": environment_sha,
        "host_executed": False,
        "verdict": None,
        "defines_verdict": False,
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    attestation_builder = getattr(backend, "build_attestation", None)
    if callable(attestation_builder):
        attestation_context = {
            "record": dict(record),
            "sessions": {
                "original": {
                    "environment": env_o,
                    "snapshot_id": original["snapshot_id"],
                    "teardown": original.get("teardown"),
                },
                "candidate": {
                    "environment": env_c,
                    "snapshot_id": candidate_result["snapshot_id"],
                    "teardown": candidate_result.get("teardown"),
                },
            },
            "timeouts": {
                "case_timeout_seconds": case_timeout,
                "overall_timeout_seconds": timeout,
            },
        }
        try:
            attestation = attestation_builder(context=attestation_context)
        except S1GuestError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise S1GuestError(
                "attestation_failed",
                f"attestation build failed: {type(exc).__name__}: {str(exc)[:200]}",
            ) from exc
        if not isinstance(attestation, dict):
            raise S1GuestError("attestation_invalid", "attestation must be a JSON object")
        errors = guest_attestation.validate_attestation_structure(
            attestation, require_authentication=True
        )
        verifier = getattr(backend, "verify_attestation", None)
        if callable(verifier):
            try:
                verifier_errors = verifier(attestation)
            except S1GuestError:
                raise
            except Exception as exc:  # noqa: BLE001
                errors.append(f"attestation_verification_error:{type(exc).__name__}")
            else:
                if isinstance(verifier_errors, list):
                    errors.extend(str(item) for item in verifier_errors)
                else:
                    errors.append("attestation_verifier_invalid_result")
        else:
            errors.append("attestation_verifier_missing")
        record["attestation"] = attestation
        record["attestation_sha256"] = _sha_obj(attestation)
        record["attestation_level"] = attestation.get("attestation_level")
        errors.extend(guest_attestation.validate_attestation_against_record(attestation, record))
        if errors:
            record.pop("attestation", None)
            record.pop("attestation_sha256", None)
            record.pop("attestation_level", None)
            raise S1GuestError("attestation_invalid", "; ".join(errors[:8])[:400])
    record_path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return record


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run S1 original/candidate in a disposable guest backend"
    )
    parser.add_argument("--context", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--candidate-sha256", required=True)
    parser.add_argument("--artifact-root", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--timeout", type=float, default=120.0)
    parser.add_argument("--case-timeout", type=float, default=2.0)
    parser.parse_args(argv)
    print(
        "run_s1_observations requires a GuestBackend adapter; the CLI has no "
        "attested backend configured",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
