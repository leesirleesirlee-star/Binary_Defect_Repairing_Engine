"""Hermetic replay of one frozen StrategyArtifactV1 against frozen S1 inputs.

This module is the module:jobs replay core for Wave 6D. It reads only a frozen
fixture (Job, StrategyArtifact, CAS objects and FROZEN_INPUTS.json), replays the
fixed S1 apply path twice through the public Jobs/Repair interfaces, compares the
deterministic outputs, and assembles a Replay Run Manifest from external
isolation/observer evidence supplied by the module:infra runner.

It never imports pipeline.ai, never calls a provider, never executes a candidate,
never invokes the verifier and never creates/edits OutcomeV2, EvidenceBundle or
ReleaseEnvelope. It emits no verifier verdict.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import platform
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pipeline.jobs import canonical, s1_service
from pipeline.repair import s1_engine
from schemas import ws2b0_semantics as wsem

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_FIXTURE = "HermeticReplayFixtureV1"
SCHEMA_RECORD = "HermeticReplayRecordV1"
SCHEMA_OUTCOME = "HermeticReplayOutcomeV1"
SCHEMA_MANIFEST = "HermeticReplayRunManifestV1"
SCHEMA_OBSERVATION = "HermeticReplayObservationV1"
SCHEMA_OBSERVATION_V2 = "HermeticReplayObservationV2"
SCHEMA_MANIFEST_V2 = "HermeticReplayRunManifestV2"
SUPPORTED_OBSERVATION_SCHEMAS = (SCHEMA_OBSERVATION, SCHEMA_OBSERVATION_V2)
ARTIFACT_PREFIX = "var/artifacts/sha256/"
HISTORICAL_BINDING_FIELDS = (
    "job_id",
    "binary_sha256",
    "contract_sha256",
    "case_set_sha256",
    "strategy_sha256",
    "candidate_sha256",
    "edit_manifest_sha256",
)
EXPECTED_KEYS = (
    "candidate_sha256",
    "edit_manifest_sha256",
    "strategy_artifact_sha256",
    "replay_outcome_sha256",
)
ALLOWED_ISOLATION_BACKENDS = (
    "sandbox_exec_macos",
    "linux_netns",
    "linux_netns_sudo",
    "bwrap_netns",
)


class ReplayError(RuntimeError):
    def __init__(self, code: str, detail: str = "", *, exit_code: int = 1):
        super().__init__(code + (": " + detail if detail else ""))
        self.code = code
        self.detail = detail
        self.exit_code = exit_code


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(text: str) -> str:
    return _sha256_bytes(text.encode("utf-8"))


def _is_hex64(value: Any) -> bool:
    return (
        isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)
    )


def canonical_json(value: Any) -> str:
    return canonical.canonical_json(value)


def json_sha256(value: Any) -> str:
    return _sha256_text(canonical_json(value))


def _strict_json(data: bytes, label: str) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ReplayError(
                    "invalid_request", f"{label}: duplicate JSON key {key!r}", exit_code=2
                )
            result[key] = value
        return result

    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=pairs)
    except ReplayError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ReplayError("invalid_request", f"{label}: invalid JSON ({exc})", exit_code=2) from exc


def _confined_regular_file(root: Path, relative: Any, label: str) -> Path:
    if not isinstance(relative, str) or not relative or relative.startswith("/"):
        raise ReplayError("fixture_integrity_failed", f"{label}: invalid relative path")
    parts = Path(relative).parts
    if any(part in ("..", "") for part in parts):
        raise ReplayError("fixture_integrity_failed", f"{label}: path escape")
    current = root
    for part in parts:
        current = current / part
        if current.is_symlink():
            raise ReplayError("fixture_integrity_failed", f"{label}: symlink not allowed")
    try:
        resolved = current.resolve(strict=True)
        resolved.relative_to(root.resolve(strict=True))
    except (OSError, ValueError) as exc:
        raise ReplayError(
            "fixture_integrity_failed", f"{label}: missing or escapes fixture root"
        ) from exc
    if not current.is_file():
        raise ReplayError("fixture_integrity_failed", f"{label}: not a regular file")
    return current


def _runtime_toolchain() -> dict[str, Any]:
    try:
        jsonschema_version = importlib.metadata.version("jsonschema")
    except Exception:  # noqa: BLE001 - metadata is best effort
        jsonschema_version = "unknown"
    return {
        "python": platform.python_version(),
        "platform": sys.platform + "-" + platform.machine(),
        "jsonschema": jsonschema_version,
        "s1_engine_sha256": _sha256_bytes((ROOT / "pipeline/repair/s1_engine.py").read_bytes()),
        "s1_service_sha256": _sha256_bytes((ROOT / "pipeline/jobs/s1_service.py").read_bytes()),
        "replay_sha256": _sha256_bytes(Path(__file__).read_bytes()),
    }


def _verify_cas_file(root: Path, ref: Any, sha: Any, label: str) -> None:
    if not isinstance(ref, str) or not isinstance(sha, str) or not _is_hex64(sha):
        raise ReplayError("fixture_integrity_failed", f"{label}: invalid CAS ref/sha")
    if ref != ARTIFACT_PREFIX + sha:
        raise ReplayError("fixture_integrity_failed", f"{label}: CAS ref does not bind sha")
    path = _confined_regular_file(root, ref, label)
    if _sha256_bytes(path.read_bytes()) != sha:
        raise ReplayError("fixture_integrity_failed", f"{label}: CAS bytes do not match sha")


@dataclass(frozen=True)
class FrozenFixture:
    root: Path
    fixture_id: str
    manifest: dict[str, Any]
    job: dict[str, Any]
    strategy: dict[str, Any]
    strategy_bytes: bytes
    descriptor: dict[str, Any]
    context: dict[str, Any]
    job_file_sha256: str
    job_canonical_sha256: str
    strategy_file_sha256: str
    binary_sha256: str
    contract_sha256: str
    case_set_sha256: str
    context_sha256: str
    toolchain_snapshot: dict[str, Any]
    historical: dict[str, Any]
    expected: dict[str, Any]


def _load_fixture(fixture_dir: str | Path, *, require_expected: bool = True) -> FrozenFixture:
    root = Path(fixture_dir)
    if root.is_symlink() or not root.is_dir():
        raise ReplayError(
            "fixture_integrity_failed", "fixture root must be a directory, not a symlink"
        )
    root = root.resolve()
    manifest_path = _confined_regular_file(root, "FROZEN_INPUTS.json", "FROZEN_INPUTS.json")
    manifest = _strict_json(manifest_path.read_bytes(), "FROZEN_INPUTS.json")
    if not isinstance(manifest, dict) or manifest.get("schema") != SCHEMA_FIXTURE:
        raise ReplayError(
            "fixture_integrity_failed", "fixture schema must be HermeticReplayFixtureV1"
        )
    fixture_id = manifest.get("fixture_id")
    if not isinstance(fixture_id, str) or not fixture_id:
        raise ReplayError("fixture_integrity_failed", "fixture_id missing")
    job_spec = manifest.get("job") if isinstance(manifest.get("job"), dict) else {}
    strategy_spec = manifest.get("strategy") if isinstance(manifest.get("strategy"), dict) else {}
    job_path = _confined_regular_file(root, job_spec.get("path"), "job.path")
    job_bytes = job_path.read_bytes()
    job = _strict_json(job_bytes, "job.json")
    if not isinstance(job, dict):
        raise ReplayError("fixture_integrity_failed", "job.json must be a JSON object")
    job_file_sha = _sha256_bytes(job_bytes)
    job_canonical_sha = _sha256_text(canonical_json(job))
    if (
        job_spec.get("file_sha256") != job_file_sha
        or job_spec.get("canonical_sha256") != job_canonical_sha
    ):
        raise ReplayError("fixture_integrity_failed", "job file/canonical SHA mismatch")
    strategy_path = _confined_regular_file(root, strategy_spec.get("path"), "strategy.path")
    strategy_bytes = strategy_path.read_bytes()
    strategy_file_sha = _sha256_bytes(strategy_bytes)
    strategy = _strict_json(strategy_bytes, "strategy-artifact.json")
    if not isinstance(strategy, dict):
        raise ReplayError(
            "fixture_integrity_failed", "strategy-artifact.json must be a JSON object"
        )
    descriptor = (
        strategy_spec.get("descriptor") if isinstance(strategy_spec.get("descriptor"), dict) else {}
    )
    if strategy_spec.get("file_sha256") != strategy_file_sha:
        raise ReplayError("fixture_integrity_failed", "strategy file SHA mismatch")
    if descriptor.get("schema") != "StrategyArtifactV1":
        raise ReplayError(
            "fixture_integrity_failed", "strategy descriptor schema must be StrategyArtifactV1"
        )
    if descriptor.get("sha256") != strategy_file_sha or descriptor.get("size") != len(
        strategy_bytes
    ):
        raise ReplayError(
            "fixture_integrity_failed", "strategy descriptor does not bind strategy file"
        )
    if descriptor.get("artifact_ref") != ARTIFACT_PREFIX + strategy_file_sha:
        raise ReplayError("fixture_integrity_failed", "strategy descriptor artifact_ref mismatch")
    bindings = manifest.get("bindings") if isinstance(manifest.get("bindings"), dict) else {}
    for key in ("job_id", "binary_sha256", "contract_sha256", "case_set_sha256", "context_sha256"):
        if key != "job_id" and not _is_hex64(bindings.get(key)):
            raise ReplayError(
                "fixture_integrity_failed", f"bindings.{key} must be a sha256 hex digest"
            )
    if bindings.get("job_id") != job.get("job_id"):
        raise ReplayError("fixture_integrity_failed", "bindings.job_id mismatch")
    _verify_cas_file(root, job["binary"].get("artifact_ref"), job["binary"].get("sha256"), "binary")
    _verify_cas_file(
        root, job["contract"].get("artifact_ref"), job["contract"].get("sha256"), "contract"
    )
    for index, record in enumerate(job.get("cases", {}).get("records", [])):
        raw = record.get("raw_artifact") if isinstance(record, dict) else None
        if not isinstance(raw, dict):
            raise ReplayError("fixture_integrity_failed", f"cases[{index}]: raw_artifact missing")
        _verify_cas_file(root, raw.get("artifact_ref"), raw.get("sha256"), f"cases[{index}]")
    _verify_cas_file(root, descriptor.get("artifact_ref"), descriptor.get("sha256"), "strategy")
    try:
        context = s1_service.prepare_context(job, descriptor, root=root)
    except Exception as exc:  # noqa: BLE001 - fail closed on any bootstrap error
        raise ReplayError(
            "fixture_integrity_failed", "prepare_context failed: " + type(exc).__name__
        ) from exc
    actual_bindings = {
        "job_id": context.get("job_id"),
        "binary_sha256": context["binary"]["sha256"],
        "contract_sha256": context["contract"]["sha256"],
        "case_set_sha256": context["cases"]["case_set_sha256"],
        "strategy_sha256": context["strategy"]["sha256"],
        "context_sha256": wsem.context_sha(context),
    }
    for key, value in actual_bindings.items():
        if bindings.get(key) != value:
            raise ReplayError(
                "fixture_integrity_failed", f"bindings.{key} does not match frozen context"
            )
    if bindings.get("strategy_sha256") != strategy_file_sha:
        raise ReplayError("fixture_integrity_failed", "bindings.strategy_sha256 mismatch")
    expected = manifest.get("expected") if isinstance(manifest.get("expected"), dict) else {}
    if require_expected:
        for key in EXPECTED_KEYS:
            if not _is_hex64(expected.get(key)):
                raise ReplayError("fixture_integrity_failed", f"expected.{key} missing or invalid")
    toolchain = (
        manifest.get("toolchain_snapshot")
        if isinstance(manifest.get("toolchain_snapshot"), dict)
        else {}
    )
    if not toolchain:
        raise ReplayError("fixture_integrity_failed", "toolchain_snapshot missing")
    historical = (
        manifest.get("historical_outcome")
        if isinstance(manifest.get("historical_outcome"), dict)
        else {}
    )
    if historical.get("sha256") is not None and not _is_hex64(historical.get("sha256")):
        raise ReplayError("fixture_integrity_failed", "historical_outcome.sha256 invalid")
    if historical.get("status") not in ("not_supplied", "supplied"):
        raise ReplayError("fixture_integrity_failed", "historical_outcome.status invalid")
    if list(historical.get("binding_fields") or []) != list(HISTORICAL_BINDING_FIELDS):
        raise ReplayError(
            "fixture_integrity_failed", "historical_outcome.binding_fields must be frozen"
        )
    if (
        manifest.get("evidence_bundle_created") is not False
        or manifest.get("release_envelope_created") is not False
    ):
        raise ReplayError(
            "fixture_integrity_failed", "fixture must declare no EvidenceBundle/ReleaseEnvelope"
        )
    return FrozenFixture(
        root=root,
        fixture_id=fixture_id,
        manifest=manifest,
        job=job,
        strategy=strategy,
        strategy_bytes=strategy_bytes,
        descriptor=descriptor,
        context=context,
        job_file_sha256=job_file_sha,
        job_canonical_sha256=job_canonical_sha,
        strategy_file_sha256=strategy_file_sha,
        binary_sha256=actual_bindings["binary_sha256"],
        contract_sha256=actual_bindings["contract_sha256"],
        case_set_sha256=actual_bindings["case_set_sha256"],
        context_sha256=actual_bindings["context_sha256"],
        toolchain_snapshot=toolchain,
        historical=historical,
        expected=expected,
    )


def _input_view(fixture: FrozenFixture) -> dict[str, Any]:
    return {
        "fixture_id": fixture.fixture_id,
        "job_id": fixture.job["job_id"],
        "job_file_sha256": fixture.job_file_sha256,
        "job_canonical_sha256": fixture.job_canonical_sha256,
        "strategy_sha256": fixture.strategy_file_sha256,
        "binary_sha256": fixture.binary_sha256,
        "contract_sha256": fixture.contract_sha256,
        "case_set_sha256": fixture.case_set_sha256,
        "context_sha256": fixture.context_sha256,
    }


def _normalize_engine_result(result: dict[str, Any]) -> dict[str, Any]:
    keys = (
        "status",
        "candidate_sha256",
        "context_sha256",
        "contract_sha256",
        "strategy_sha256",
        "job_id",
        "atoms",
        "entry_vaddr",
        "stub_size",
        "reject_message_len",
        "cave_path",
        "injection",
    )
    return {key: result.get(key) for key in keys}


def _build_outcome(
    fixture: FrozenFixture, engine: dict[str, Any], outputs: dict[str, Any]
) -> dict[str, Any]:
    return {
        "schema": SCHEMA_OUTCOME,
        "fixture_id": fixture.fixture_id,
        "input": _input_view(fixture),
        "engine": engine,
        "outputs": outputs,
    }


def _extract_historical(doc: Any, path: str) -> Any:
    current = doc
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


HISTORICAL_PATHS = {
    "job_id": "job_id",
    "binary_sha256": "bindings.binary_sha256",
    "contract_sha256": "bindings.contract_sha256",
    "case_set_sha256": "bindings.case_set_sha256",
    "strategy_sha256": "bindings.strategy_sha256",
    "candidate_sha256": "bindings.candidate_sha256",
    "edit_manifest_sha256": "bindings.edit_manifest_sha256",
}


def _check_historical(
    fixture: FrozenFixture, path: str | Path | None, record: dict[str, Any]
) -> dict[str, Any]:
    if path is None:
        return {"status": "not_supplied", "sha256": None, "fields_checked": []}
    target = Path(path)
    if not target.is_file():
        raise ReplayError("historical_outcome_mismatch", "historical outcome file is missing")
    raw = target.read_bytes()
    actual_sha = _sha256_bytes(raw)
    declared_sha = fixture.historical.get("sha256")
    if declared_sha is not None and declared_sha != actual_sha:
        raise ReplayError(
            "historical_outcome_mismatch", "historical outcome file SHA does not match fixture"
        )
    doc = _strict_json(raw, "historical-outcome")
    expected_values = {
        "job_id": record["job_id"],
        "binary_sha256": record["input"]["binary_sha256"],
        "contract_sha256": record["input"]["contract_sha256"],
        "case_set_sha256": record["input"]["case_set_sha256"],
        "strategy_sha256": record["input"]["strategy_sha256"],
        "candidate_sha256": record["outputs"]["candidate_sha256"],
        "edit_manifest_sha256": record["outputs"]["edit_manifest_sha256"],
    }
    checked: list[str] = []
    for field in HISTORICAL_BINDING_FIELDS:
        value = _extract_historical(doc, HISTORICAL_PATHS[field])
        if value != expected_values[field]:
            raise ReplayError(
                "historical_outcome_mismatch",
                f"historical outcome binding mismatch for {field}",
            )
        checked.append(field)
    return {"status": "matched", "sha256": actual_sha, "fields_checked": checked}


def _replay_fail(out: Path, code: str, detail: str) -> None:
    shutil.rmtree(out, ignore_errors=True)
    raise ReplayError(code, detail)


def _replay(
    fixture_dir: str | Path,
    out_dir: str | Path,
    *,
    run_index: int = 1,
    historical_outcome: str | Path | None = None,
    require_expected: bool = True,
) -> dict[str, Any]:
    fixture = _load_fixture(fixture_dir, require_expected=require_expected)
    out = Path(out_dir)
    if out.exists():
        raise ReplayError("output_exists", "out directory already exists", exit_code=2)
    try:
        out.mkdir(parents=True, exist_ok=False)
    except OSError as exc:
        raise ReplayError("output_exists", "cannot create out directory", exit_code=2) from exc
    try:
        engine_result = s1_engine.apply_strategy(
            fixture.context,
            fixture.strategy,
            out,
            artifact_root=fixture.root,
            strategy_bytes=fixture.strategy_bytes,
        )
    except Exception as exc:  # noqa: BLE001 - normalize all apply failures
        _replay_fail(out, "strategy_failed", type(exc).__name__ + ": " + str(exc))
    if not isinstance(engine_result, dict) or engine_result.get("status") != "applied":
        _replay_fail(out, "strategy_failed", "apply_strategy did not return status=applied")
    candidate_path = out / "candidate.elf"
    manifest_path = out / "strategy-manifest.json"
    artifact_out_path = out / "strategy-artifact.json"
    if (
        not candidate_path.is_file()
        or not manifest_path.is_file()
        or not artifact_out_path.is_file()
    ):
        _replay_fail(out, "strategy_failed", "apply_strategy outputs are incomplete")
    outputs = {
        "candidate_sha256": _sha256_bytes(candidate_path.read_bytes()),
        "edit_manifest_sha256": _sha256_bytes(manifest_path.read_bytes()),
        "strategy_artifact_sha256": _sha256_bytes(artifact_out_path.read_bytes()),
    }
    engine = _normalize_engine_result(engine_result)
    if engine.get("candidate_sha256") != outputs["candidate_sha256"]:
        _replay_fail(out, "strategy_failed", "engine result candidate SHA disagrees with file")
    outcome = _build_outcome(fixture, engine, outputs)
    outcome_sha = json_sha256(outcome)
    actual = {**outputs, "replay_outcome_sha256": outcome_sha}
    for key in EXPECTED_KEYS:
        if key in fixture.expected and fixture.expected.get(key) != actual[key]:
            _replay_fail(out, "expected_mismatch", f"expected.{key} does not match replay output")
    expected_checked = all(key in fixture.expected for key in EXPECTED_KEYS)
    record: dict[str, Any] = {
        "schema": SCHEMA_RECORD,
        "run_index": run_index,
        "fixture_id": fixture.fixture_id,
        "status": "applied",
        "job_id": fixture.job["job_id"],
        "input": _input_view(fixture),
        "toolchain": _runtime_toolchain(),
        "outputs": outputs,
        "outcome": outcome,
        "outcome_sha256": outcome_sha,
        "expected_checked": expected_checked,
        "historical_outcome": None,
        "verdict": None,
        "evidence_bundle_created": False,
        "release_envelope_created": False,
    }
    historical = _check_historical(fixture, historical_outcome, record)
    record["historical_outcome"] = historical
    record_path = out / "replay_record.json"
    record_path.write_text(
        json.dumps(record, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return record


def _record_sha(record: dict[str, Any]) -> str:
    return json_sha256(record)


def _strict_int(value: Any, label: str, *, minimum: int = 0) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        raise ReplayError("observation_invalid", f"{label} must be an integer >= {minimum}")
    return value


def _validate_observation_v2(observation: Any) -> dict[str, Any]:
    if not isinstance(observation, dict) or observation.get("schema") != SCHEMA_OBSERVATION_V2:
        raise ReplayError("observation_invalid", "schema must be HermeticReplayObservationV2")
    for key in ("main_sha", "tested_code_sha", "evidence_commit_sha"):
        value = observation.get(key)
        if (
            not isinstance(value, str)
            or len(value) != 40
            or any(c not in "0123456789abcdef" for c in value)
        ):
            raise ReplayError("observation_invalid", f"{key} must be a 40-hex commit SHA")
    if not isinstance(observation.get("working_tree_clean"), bool):
        raise ReplayError("observation_invalid", "working_tree_clean must be boolean")
    isolation = observation.get("isolation")
    if (
        not isinstance(isolation, dict)
        or isolation.get("backend") not in ALLOWED_ISOLATION_BACKENDS
    ):
        raise ReplayError("observation_invalid", "isolation.backend unsupported")
    if not isinstance(isolation.get("available"), bool):
        raise ReplayError("observation_invalid", "isolation.available must be boolean")
    credentials = isolation.get("credentials")
    if not isinstance(credentials, dict):
        raise ReplayError("observation_invalid", "isolation.credentials missing")
    for key in ("allowlist", "stripped_names", "forbidden_present"):
        if not isinstance(credentials.get(key), list):
            raise ReplayError("observation_invalid", f"isolation.credentials.{key} must be a list")
    if isolation.get("filesystem_policy") not in ("standard", "strict"):
        raise ReplayError("observation_invalid", "isolation.filesystem_policy invalid")
    filesystem = isolation.get("filesystem")
    if not isinstance(filesystem, dict) or filesystem.get("mode") not in ("standard", "strict"):
        raise ReplayError("observation_invalid", "isolation.filesystem missing")
    resource = isolation.get("resource")
    if not isinstance(resource, dict) or resource.get("profile") not in ("standard", "strict"):
        raise ReplayError("observation_invalid", "isolation.resource missing")
    policy_doc = resource.get("policy")
    if (
        not isinstance(policy_doc, dict)
        or policy_doc.get("policy_version") != "HermeticResourcePolicyV1"
        or not _is_hex64(policy_doc.get("policy_sha256"))
    ):
        raise ReplayError("observation_invalid", "isolation.resource.policy invalid")
    if not isinstance(resource.get("observed"), dict):
        raise ReplayError("observation_invalid", "isolation.resource.observed missing")
    control = observation.get("positive_control")
    if not isinstance(control, dict):
        raise ReplayError("observation_invalid", "positive_control missing")
    for part in ("observer", "isolation", "child"):
        if not isinstance(control.get(part), dict):
            raise ReplayError("observation_invalid", f"positive_control.{part} missing")
    _strict_int(observation.get("provider_call_count"), "provider_call_count")
    _strict_int(observation.get("network_events"), "network_events")
    _strict_int(observation.get("network_attempt_count"), "network_attempt_count")
    syscall_count = observation.get("network_syscall_count")
    if syscall_count is not None:
        _strict_int(syscall_count, "network_syscall_count")
    child = observation.get("child_processes")
    if not isinstance(child, dict):
        raise ReplayError("observation_invalid", "child_processes missing")
    _strict_int(child.get("count"), "child_processes.count")
    _strict_int(child.get("popen_events"), "child_processes.popen_events")
    trace = observation.get("syscall_trace")
    if not isinstance(trace, dict):
        raise ReplayError("observation_invalid", "syscall_trace missing")
    trace_count = trace.get("network_syscall_count")
    if trace_count is not None:
        _strict_int(trace_count, "syscall_trace.network_syscall_count")
    network = observation.get("network")
    if not isinstance(network, dict) or network.get("schema") != "HermeticNetworkMatrixV1":
        raise ReplayError("observation_invalid", "network matrix missing")
    counts = network.get("counts")
    if not isinstance(counts, dict):
        raise ReplayError("observation_invalid", "network.counts missing")
    _strict_int(counts.get("network_attempt_count"), "network.counts.network_attempt_count")
    if counts.get("network_syscall_count") is not None:
        _strict_int(counts.get("network_syscall_count"), "network.counts.network_syscall_count")
    if not isinstance(network.get("classes"), dict) or not isinstance(
        network.get("limitations"), list
    ):
        raise ReplayError("observation_invalid", "network matrix structure invalid")
    provenance = observation.get("provenance")
    if not isinstance(provenance, dict):
        raise ReplayError("observation_invalid", "provenance missing")
    expected_versions = {
        "manifest_schema_version": SCHEMA_MANIFEST_V2,
        "filesystem_policy_version": "HermeticFilesystemPolicyV1",
        "resource_policy_version": "HermeticResourcePolicyV1",
        "network_policy_version": "HermeticNetworkCoverageV1",
        "guard_version": "wave6d-guard-v1",
    }
    for key, expected in expected_versions.items():
        if provenance.get(key) != expected:
            raise ReplayError("observation_invalid", f"provenance.{key} unsupported")
    for key in ("runner_sha256", "guard_sha256", "probe_sha256", "replay_sha256"):
        if not _is_hex64(provenance.get(key)):
            raise ReplayError("observation_invalid", f"provenance.{key} invalid")
    for key in ("os", "kernel", "python", "dependency_fingerprint"):
        if not isinstance(provenance.get(key), str) or not provenance.get(key):
            raise ReplayError("observation_invalid", f"provenance.{key} missing")
    evidence = observation.get("evidence")
    if not isinstance(evidence, dict) or not isinstance(evidence.get("files"), list):
        raise ReplayError("observation_invalid", "evidence.files missing")
    seen_paths: set[str] = set()
    for entry in evidence["files"]:
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("path"), str)
            or not _is_hex64(entry.get("sha256"))
        ):
            raise ReplayError("observation_invalid", "evidence file entry invalid")
        path = entry["path"]
        if path in seen_paths or path.startswith("/") or ".." in Path(path).parts:
            raise ReplayError("observation_invalid", "evidence path duplicate or invalid")
        seen_paths.add(path)
    if json_sha256(evidence["files"]) != evidence.get("evidence_sha256"):
        raise ReplayError("observation_invalid", "evidence_sha256 does not match evidence.files")
    for key in ("run_log_sha256", "observer_evidence_sha256"):
        if not _is_hex64(evidence.get(key)):
            raise ReplayError("observation_invalid", f"evidence.{key} invalid")
    return observation


def _validate_observation(observation: Any) -> dict[str, Any]:
    if isinstance(observation, dict) and observation.get("schema") == SCHEMA_OBSERVATION_V2:
        return _validate_observation_v2(observation)
    if not isinstance(observation, dict) or observation.get("schema") != SCHEMA_OBSERVATION:
        raise ReplayError("observation_invalid", "schema must be HermeticReplayObservationV1")
    for key in ("main_sha", "tested_code_sha"):
        value = observation.get(key)
        if (
            not isinstance(value, str)
            or len(value) != 40
            or any(c not in "0123456789abcdef" for c in value)
        ):
            raise ReplayError("observation_invalid", f"{key} must be a 40-hex commit SHA")
    if not isinstance(observation.get("working_tree_clean"), bool):
        raise ReplayError("observation_invalid", "working_tree_clean must be boolean")
    isolation = observation.get("isolation")
    if not isinstance(isolation, dict):
        raise ReplayError("observation_invalid", "isolation missing")
    if isolation.get("backend") not in ALLOWED_ISOLATION_BACKENDS:
        raise ReplayError("observation_invalid", "isolation.backend unsupported")
    if not isinstance(isolation.get("available"), bool):
        raise ReplayError("observation_invalid", "isolation.available must be boolean")
    credentials = isolation.get("credentials")
    if not isinstance(credentials, dict):
        raise ReplayError("observation_invalid", "isolation.credentials missing")
    for key in ("allowlist", "stripped_names", "forbidden_present"):
        if not isinstance(credentials.get(key), list):
            raise ReplayError("observation_invalid", f"isolation.credentials.{key} must be a list")
    control = observation.get("positive_control")
    if not isinstance(control, dict):
        raise ReplayError("observation_invalid", "positive_control missing")
    for part in ("observer", "isolation", "child"):
        if not isinstance(control.get(part), dict):
            raise ReplayError("observation_invalid", f"positive_control.{part} missing")
    _strict_int(observation.get("provider_call_count"), "provider_call_count")
    _strict_int(observation.get("network_events"), "network_events")
    child = observation.get("child_processes")
    if not isinstance(child, dict):
        raise ReplayError("observation_invalid", "child_processes missing")
    _strict_int(child.get("count"), "child_processes.count")
    _strict_int(child.get("popen_events"), "child_processes.popen_events")
    trace = observation.get("syscall_trace")
    if not isinstance(trace, dict):
        raise ReplayError("observation_invalid", "syscall_trace missing")
    count = trace.get("network_syscall_count")
    if count is not None:
        _strict_int(count, "syscall_trace.network_syscall_count")
    evidence = observation.get("evidence")
    if not isinstance(evidence, dict) or not isinstance(evidence.get("files"), list):
        raise ReplayError("observation_invalid", "evidence.files missing")
    for entry in evidence["files"]:
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("path"), str)
            or not _is_hex64(entry.get("sha256"))
        ):
            raise ReplayError("observation_invalid", "evidence file entry invalid")
    if json_sha256(evidence["files"]) != evidence.get("evidence_sha256"):
        raise ReplayError("observation_invalid", "evidence_sha256 does not match evidence.files")
    for key in ("run_log_sha256", "observer_evidence_sha256"):
        if not _is_hex64(evidence.get(key)):
            raise ReplayError("observation_invalid", f"evidence.{key} invalid")
    return observation


def _record_compare(record_a: dict[str, Any], record_b: dict[str, Any]) -> dict[str, bool]:
    core_a = {
        key: value for key, value in record_a.items() if key not in ("run_index", "record_sha256")
    }
    core_b = {
        key: value for key, value in record_b.items() if key not in ("run_index", "record_sha256")
    }
    return {
        "input_equal": record_a.get("input") == record_b.get("input"),
        "status_equal": record_a.get("status") == record_b.get("status") == "applied",
        "candidate_sha_equal": record_a.get("outputs", {}).get("candidate_sha256")
        == record_b.get("outputs", {}).get("candidate_sha256"),
        "edit_manifest_sha_equal": record_a.get("outputs", {}).get("edit_manifest_sha256")
        == record_b.get("outputs", {}).get("edit_manifest_sha256"),
        "strategy_artifact_sha_equal": record_a.get("outputs", {}).get("strategy_artifact_sha256")
        == record_b.get("outputs", {}).get("strategy_artifact_sha256"),
        "outcome_sha_equal": record_a.get("outcome_sha256") == record_b.get("outcome_sha256"),
        "records_equal": core_a == core_b,
    }


def _manifest_status(
    fixture: FrozenFixture,
    records: list[dict[str, Any]],
    observation: dict[str, Any],
    comparison: dict[str, bool],
) -> tuple[str, list[str]]:
    failures: list[str] = []
    if not observation["working_tree_clean"]:
        failures.append("dirty_worktree")
    isolation = observation["isolation"]
    control = observation["positive_control"]
    if not isolation.get("available") or isolation.get("backend") not in ALLOWED_ISOLATION_BACKENDS:
        failures.append("isolation_unavailable")
    if control["observer"].get("status") != "observed":
        failures.append("observer_invalid")
    if control["isolation"].get("status") != "blocked":
        failures.append("isolation_invalid")
    if control["child"].get("status") != "blocked":
        failures.append("child_control_failed")
    if observation["provider_call_count"] != 0:
        failures.append("provider_calls_detected")
    if observation["network_events"] != 0:
        failures.append("network_attempt_detected")
    trace_count = observation["syscall_trace"].get("network_syscall_count")
    if trace_count not in (None, 0):
        failures.append("network_syscall_detected")
    if observation["isolation"]["credentials"].get("forbidden_present"):
        failures.append("credentials_present")
    if not all(comparison.values()):
        failures.append("replay_mismatch")
    historical_states = [record.get("historical_outcome", {}).get("status") for record in records]
    if any(
        state == "mismatch" or state not in ("not_supplied", "matched")
        for state in historical_states
    ):
        failures.append("historical_outcome_mismatch")
    order = (
        "dirty_worktree",
        "isolation_unavailable",
        "observer_invalid",
        "isolation_invalid",
        "child_control_failed",
        "provider_calls_detected",
        "network_attempt_detected",
        "network_syscall_detected",
        "credentials_present",
        "replay_mismatch",
        "historical_outcome_mismatch",
    )
    for status in order:
        if status in failures:
            return status, failures
    if records[0].get("status") != "applied" or records[1].get("status") != "applied":
        return "replay_failed", ["replay_failed"]
    if fixture.expected.get("replay_outcome_sha256") != records[0].get("outcome_sha256"):
        return "expected_mismatch", ["expected_mismatch"]
    return "consistent", []


def build_manifest(
    fixture_dir: str | Path,
    record_a_path: str | Path,
    record_b_path: str | Path,
    observation_path: str | Path,
) -> dict[str, Any]:
    fixture = _load_fixture(fixture_dir, require_expected=True)
    records: list[dict[str, Any]] = []
    for path, expected_index in ((record_a_path, 1), (record_b_path, 2)):
        raw = Path(path).read_bytes()
        record = _strict_json(raw, str(path))
        if not isinstance(record, dict) or record.get("schema") != SCHEMA_RECORD:
            raise ReplayError("replay_mismatch", "record schema invalid")
        if record.get("run_index") != expected_index:
            raise ReplayError("replay_mismatch", "record run_index must be 1 and 2")
        if record.get("fixture_id") != fixture.fixture_id:
            raise ReplayError("replay_mismatch", "record fixture_id mismatch")
        if record.get("status") != "applied":
            raise ReplayError("replay_mismatch", "record is not applied")
        record["record_sha256"] = _sha256_bytes(raw)
        records.append(record)
    observation = _validate_observation(
        _strict_json(Path(observation_path).read_bytes(), "observation")
    )
    comparison = _record_compare(records[0], records[1])
    status, failures = _manifest_status(fixture, records, observation, comparison)
    historical = records[0].get("historical_outcome")
    historical_status = historical.get("status") if isinstance(historical, dict) else "not_supplied"
    historical_checked = historical_status == "matched"
    input_view = _input_view(fixture)
    run_id_basis = {
        "fixture_id": fixture.fixture_id,
        "input": input_view,
        "isolation": observation["isolation"]["backend"],
        "tested_code_sha": observation["tested_code_sha"],
    }
    manifest: dict[str, Any] = {
        "schema": SCHEMA_MANIFEST,
        "run_id": "hrr-" + json_sha256(run_id_basis)[:16],
        "generated_by": {"tool": "pipeline.jobs.replay", "format_version": 1},
        "main_sha": observation["main_sha"],
        "tested_code_sha": observation["tested_code_sha"],
        "working_tree_clean": observation["working_tree_clean"],
        "input": input_view,
        "fixture_provenance": fixture.manifest.get("provenance", {}),
        "historical_outcome_sha256": historical.get("sha256") if historical_checked else None,
        "historical_outcome_binding_fields": list(HISTORICAL_BINDING_FIELDS),
        "outcome_sha256": records[0].get("outcome_sha256"),
        "outcome_consistency": "matched" if historical_checked else "not_supplied",
        "scope": "historical_outcome_checked" if historical_checked else "fixture_replay_only",
        "isolation": observation["isolation"],
        "positive_control": observation["positive_control"],
        "provider_call_count": observation["provider_call_count"],
        "network_events": observation["network_events"],
        "child_processes": observation["child_processes"],
        "syscall_trace": observation["syscall_trace"],
        "runs": [
            {"run_index": index + 1, "record": record, "record_sha256": record["record_sha256"]}
            for index, record in enumerate(records)
        ],
        "comparison": comparison,
        "hashes": {
            "run_log_sha256": observation["evidence"]["run_log_sha256"],
            "observer_evidence_sha256": observation["evidence"]["observer_evidence_sha256"],
            "evidence_sha256": observation["evidence"]["evidence_sha256"],
            "observation_sha256": _sha256_bytes(Path(observation_path).read_bytes()),
        },
        "evidence_files": observation["evidence"]["files"],
        "toolchain": {
            "fixture_snapshot": fixture.toolchain_snapshot,
            "runtime": records[0].get("toolchain"),
            "exact_match": fixture.toolchain_snapshot == records[0].get("toolchain"),
        },
        "replay_status": status,
        "failure_reasons": failures,
        "evidence_bundle_created": False,
        "release_envelope_created": False,
        "verdict": None,
    }
    if observation["schema"] == SCHEMA_OBSERVATION_V2:
        runtime = records[0].get("toolchain") or {}
        snapshot = fixture.toolchain_snapshot
        diff = sorted(
            key for key in set(snapshot) | set(runtime) if snapshot.get(key) != runtime.get(key)
        )
        manifest.update(
            {
                "schema": SCHEMA_MANIFEST_V2,
                "generated_by": {"tool": "pipeline.jobs.replay", "format_version": 2},
                "evidence_commit_sha": observation["evidence_commit_sha"],
                "network_attempt_count": observation["network_attempt_count"],
                "network_syscall_count": observation["network_syscall_count"],
                "network": observation["network"],
                "provenance": observation["provenance"],
            }
        )
        manifest["toolchain"] = {
            "fixture_snapshot": snapshot,
            "runtime": runtime,
            "exact_match": snapshot == runtime,
            "diff": diff,
        }
        manifest["hashes"]["manifest_content_sha256"] = json_sha256(manifest)
    return manifest


def _write_new_json(path: str | Path, value: Any) -> None:
    target = Path(path)
    if target.exists():
        raise ReplayError("output_exists", f"refusing to overwrite {target.name}", exit_code=2)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def _fixture_summary(fixture: FrozenFixture) -> dict[str, Any]:
    return {
        "status": "ok",
        "fixture_id": fixture.fixture_id,
        "input": _input_view(fixture),
        "toolchain_snapshot": fixture.toolchain_snapshot,
        "expected": fixture.expected,
        "historical_outcome": fixture.historical,
        "evidence_bundle_created": False,
        "release_envelope_created": False,
        "verdict": None,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Hermetic replay core for frozen S1 StrategyArtifactV1 fixtures"
    )
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check-fixture")
    check.add_argument("--fixture", required=True)
    replay = sub.add_parser("replay")
    replay.add_argument("--fixture", required=True)
    replay.add_argument("--out", required=True)
    replay.add_argument("--run-index", type=int, default=1)
    replay.add_argument("--historical-outcome", default=None)
    manifest = sub.add_parser("manifest")
    manifest.add_argument("--fixture", required=True)
    manifest.add_argument("--record-a", required=True)
    manifest.add_argument("--record-b", required=True)
    manifest.add_argument("--observation", required=True)
    manifest.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "check-fixture":
            fixture = _load_fixture(args.fixture, require_expected=True)
            print(json.dumps(_fixture_summary(fixture), ensure_ascii=False, sort_keys=True))
            return 0
        if args.command == "replay":
            record = _replay(
                args.fixture,
                args.out,
                run_index=args.run_index,
                historical_outcome=args.historical_outcome,
            )
            print(
                json.dumps(
                    {
                        "status": "applied",
                        "run_index": args.run_index,
                        "record_sha256": _record_sha(record),
                        "outcome_sha256": record["outcome_sha256"],
                        "historical_outcome": record["historical_outcome"],
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                )
            )
            return 0
        if args.command == "manifest":
            manifest_doc = build_manifest(
                args.fixture, args.record_a, args.record_b, args.observation
            )
            _write_new_json(args.out, manifest_doc)
            print(
                json.dumps(
                    {
                        "replay_status": manifest_doc["replay_status"],
                        "scope": manifest_doc["scope"],
                        "run_id": manifest_doc["run_id"],
                        "failure_reasons": manifest_doc["failure_reasons"],
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                )
            )
            return 0 if manifest_doc["replay_status"] == "consistent" else 1
    except ReplayError as exc:
        print(
            json.dumps(
                {"error": exc.code, "detail": exc.detail, "status": "error"}, ensure_ascii=False
            )
        )
        return exc.exit_code
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(
            json.dumps({"error": "internal_error", "detail": type(exc).__name__, "status": "error"})
        )
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
