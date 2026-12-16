"""Compatibility facade for the historical S1.1 contract-compliance tool.

Compliance authority lives in `pipeline.verify.legacy_contract_compliance`
(M3, `module:verify`, issue #277). This facade contains no compliance checks:
it forwards `compliant`, `checks`, `failed`, the binding hashes and
`reconstruct_detail` from M3 unchanged after calling M3's `check_candidate`
through the historical keyword signature. The facade never bypasses or
re-derives M3's verdict.

The historical `rebuild=True` diagnostic is orchestrated here (`module:infra`,
issue #280 / Plan 36 §3.4): the facade invokes the M5 package-owned legacy
engine CLI (`python -m pipeline.repair.legacy_s1_cli`) as a separate
subprocess, compares the regenerated candidate/manifest with the supplied
files, and attaches the comparison under the legacy `rebuilt` key plus
explicit `rebuild_diagnostic` fields. It never imports M5, and rebuild
equality, mismatch, engine failure, timeout or a forged record can never change
M3's `compliant`/`checks`/`failed`.

This remains the legacy ContractV2 fixture/replay surface. It does not import
or replace the generic S1 checker, does not create a job/task lifecycle and
never executes a candidate ELF on the host (the subprocess runs only the M5
Python CLI, never the candidate or original binary). See
`docs/plan/38-legacy-facade-wrappers.md`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.verify import legacy_contract_compliance as _m3  # noqa: E402
from pipeline.verify.legacy_contract_compliance import check_contract  # noqa: E402

ENGINE_CLI_MODULE = "pipeline.repair.legacy_s1_cli"
REBUILD_TIMEOUT_SECONDS = 120.0
REBUILD_DEFAULT_PARAMETERS = {"bound": 10, "array_bytes": 40, "element_bytes": 4}
FACADE_OWNER = "M2 legacy compatibility facade"
STRATEGY_MANIFEST_KIND = "strategy-apply-record"

__all__ = ["check_candidate", "check_contract", "main"]


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _failure_rebuilt(
    *,
    status: str,
    error_code: str | None,
    error: str | None,
    returncode: int | None,
    timeout_seconds: float,
) -> dict[str, Any]:
    """Diagnostic-only failure record; comparisons fail closed."""
    return {
        "candidate_identical": False,
        "manifest_identical": False,
        "rebuilt_candidate_sha256": None,
        "rebuilt_manifest_sha256": None,
        "performed": False,
        "status": status,
        "error_code": error_code,
        "error": error,
        "returncode": returncode,
        "timeout_seconds": timeout_seconds,
        "affects_compliance": False,
        "source": ENGINE_CLI_MODULE,
    }


def _evaluate_engine_run(
    *,
    proc: Any,
    out_dir: Path,
    supplied_candidate: bytes,
    supplied_manifest: dict[str, Any],
    timeout_seconds: float,
) -> dict[str, Any]:
    """Compare the engine CLI's actual output files with the supplied files.

    The stdout envelope is only a success gate; its self-reported hashes and
    paths are never used for equality or compliance.
    """
    stdout = proc.stdout if isinstance(proc.stdout, str) else ""
    stderr = proc.stderr if isinstance(proc.stderr, str) else ""
    envelope: Any = None
    try:
        envelope = json.loads(stdout)
    except (TypeError, ValueError):
        envelope = None
    if proc.returncode != 0:
        engine_code = envelope.get("error_code") if isinstance(envelope, dict) else None
        engine_error = envelope.get("error") if isinstance(envelope, dict) else None
        has_envelope_code = isinstance(engine_code, str) and bool(engine_code)
        error_code = engine_code if has_envelope_code else "rebuild_nonzero_exit"
        if not isinstance(engine_error, str) or not engine_error:
            tail = (stderr or stdout or "").strip()
            engine_error = f"engine CLI exited {proc.returncode}"
            if tail:
                engine_error += f": {tail[-300:]}"
        return _failure_rebuilt(
            status="engine_rejected" if has_envelope_code else "engine_error",
            error_code=error_code,
            error=engine_error[:400],
            returncode=proc.returncode,
            timeout_seconds=timeout_seconds,
        )
    if (
        not isinstance(envelope, dict)
        or envelope.get("kind") != "legacy-s1-cli-result"
        or envelope.get("schema_version") != 1
        or envelope.get("ok") is not True
        or not isinstance(envelope.get("result"), dict)
    ):
        detail = ""
        if isinstance(envelope, dict):
            raw_error = envelope.get("error") or envelope.get("error_code")
            if raw_error:
                detail = f": {raw_error}"
        return _failure_rebuilt(
            status="invalid_output",
            error_code="rebuild_invalid_output",
            error="engine CLI did not emit a successful legacy-s1-cli-result envelope"
            + detail,
            returncode=proc.returncode,
            timeout_seconds=timeout_seconds,
        )
    try:
        rebuilt_candidate = (out_dir / "candidate.elf").read_bytes()
        rebuilt_manifest_bytes = (out_dir / "strategy-manifest.json").read_bytes()
        rebuilt_manifest = json.loads(rebuilt_manifest_bytes.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001 - fail closed with explicit diagnostics
        return _failure_rebuilt(
            status="invalid_output",
            error_code="rebuild_missing_output",
            error=f"engine CLI output files could not be read: {type(exc).__name__}: {exc}"[
                :300
            ],
            returncode=proc.returncode,
            timeout_seconds=timeout_seconds,
        )
    if not isinstance(rebuilt_manifest, dict):
        return _failure_rebuilt(
            status="invalid_output",
            error_code="rebuild_invalid_output",
            error="rebuilt strategy-manifest.json root is not a JSON object",
            returncode=proc.returncode,
            timeout_seconds=timeout_seconds,
        )
    candidate_identical = rebuilt_candidate == supplied_candidate
    manifest_identical = rebuilt_manifest == supplied_manifest
    return {
        "candidate_identical": candidate_identical,
        "manifest_identical": manifest_identical,
        "rebuilt_candidate_sha256": _sha256(rebuilt_candidate),
        "rebuilt_manifest_sha256": _sha256(
            json.dumps(rebuilt_manifest, sort_keys=True).encode()
        ),
        "performed": True,
        "status": "matched" if (candidate_identical and manifest_identical) else "mismatch",
        "error_code": None,
        "error": None,
        "returncode": proc.returncode,
        "timeout_seconds": timeout_seconds,
        "affects_compliance": False,
        "source": ENGINE_CLI_MODULE,
    }


def _diagnostic_reason(rebuilt: dict[str, Any]) -> str:
    if rebuilt["status"] == "matched":
        return (
            "M2 compatibility facade rebuilt the candidate via the M5 public CLI "
            "subprocess; regenerated candidate and manifest match the supplied files; "
            "diagnostic only, M3 compliance is independent"
        )
    if rebuilt["status"] == "mismatch":
        return (
            "M2 compatibility facade rebuilt the candidate via the M5 public CLI "
            "subprocess; regenerated output differs from the supplied files "
            f"(candidate_identical={rebuilt['candidate_identical']}, "
            f"manifest_identical={rebuilt['manifest_identical']}); diagnostic only, "
            "M3 compliance is independent"
        )
    return (
        f"rebuild diagnostic did not produce a comparison ({rebuilt['status']}"
        f"/{rebuilt['error_code']}); diagnostic only, M3 compliance is independent"
    )


def _apply_rebuilt_diagnostic(
    result: dict[str, Any],
    diagnostic: dict[str, Any],
    rebuilt: dict[str, Any] | None,
) -> dict[str, Any]:
    diagnostic.update(
        {
            "requested": True,
            "performed": bool(rebuilt["performed"]) if rebuilt is not None else False,
            "owner": FACADE_OWNER,
            "affects_compliance": False,
            "candidate_identical": (
                rebuilt["candidate_identical"] if rebuilt is not None else None
            ),
            "manifest_identical": (
                rebuilt["manifest_identical"] if rebuilt is not None else None
            ),
            "error_code": rebuilt["error_code"] if rebuilt is not None else None,
            "error": rebuilt["error"] if rebuilt is not None else None,
            "returncode": rebuilt["returncode"] if rebuilt is not None else None,
            "timeout_seconds": (
                rebuilt["timeout_seconds"] if rebuilt is not None else REBUILD_TIMEOUT_SECONDS
            ),
            "status": rebuilt["status"] if rebuilt is not None else "skipped",
            "reason": (
                _diagnostic_reason(rebuilt)
                if rebuilt is not None
                else "rebuild skipped; no engine subprocess was started"
            ),
        }
    )
    result["rebuilt"] = rebuilt
    result["rebuild_diagnostic"] = diagnostic
    return result


def check_candidate(
    *,
    case_dir: str | Path,
    candidate_path: str | Path,
    manifest_path: str | Path,
    artifact_path: str | Path | None = None,
    rebuild: bool = False,
    site_override: dict[str, Any] | None = None,
    parameters: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Forward compliance to M3 and attach diagnostic-only rebuild metadata."""
    result = _m3.check_candidate(
        case_dir=case_dir,
        candidate_path=candidate_path,
        manifest_path=manifest_path,
        artifact_path=artifact_path,
        rebuild=rebuild,
        site_override=site_override,
        parameters=parameters,
    )
    if not rebuild:
        return result

    diagnostic = dict(result.get("rebuild_diagnostic") or {})
    diagnostic.update(
        {
            "requested": True,
            "owner": FACADE_OWNER,
            "affects_compliance": False,
            "artifact_path_provided": artifact_path is not None,
            "parameters_provided": parameters is not None,
        }
    )

    def skipped(reason: str, *, error_code: str | None = None) -> dict[str, Any]:
        diagnostic.update(
            {
                "performed": False,
                "status": "skipped",
                "reason": reason,
                "error_code": error_code,
                "error": None,
                "candidate_identical": None,
                "manifest_identical": None,
                "returncode": None,
                "timeout_seconds": REBUILD_TIMEOUT_SECONDS,
            }
        )
        result["rebuilt"] = None
        result["rebuild_diagnostic"] = diagnostic
        return result

    if artifact_path is None:
        return skipped(
            "rebuild requires artifact_path; no engine subprocess was started"
        )
    try:
        supplied_manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001 - fail closed with explicit diagnostics
        return skipped(
            f"manifest could not be read for rebuild: {type(exc).__name__}: {exc}"[:300],
            error_code="rebuild_manifest_unreadable",
        )
    if not isinstance(supplied_manifest, dict):
        return skipped(
            "manifest JSON root is not an object; rebuild skipped",
            error_code="rebuild_manifest_invalid",
        )
    if supplied_manifest.get("kind") != STRATEGY_MANIFEST_KIND:
        return skipped(
            "rebuild only applies to strategy-apply-record manifests; skipped"
        )
    timeout_seconds = float(REBUILD_TIMEOUT_SECONDS)
    try:
        supplied_candidate = Path(candidate_path).read_bytes()
    except Exception as exc:  # noqa: BLE001 - fail closed with explicit diagnostics
        rebuilt = _failure_rebuilt(
            status="input_error",
            error_code="rebuild_candidate_unreadable",
            error=f"candidate could not be read for rebuild: {type(exc).__name__}: {exc}"[
                :300
            ],
            returncode=None,
            timeout_seconds=timeout_seconds,
        )
        return _apply_rebuilt_diagnostic(result, diagnostic, rebuilt)

    effective_parameters = parameters or dict(REBUILD_DEFAULT_PARAMETERS)
    try:
        with tempfile.TemporaryDirectory(prefix="bdre-legacy-rebuild-") as tmp:
            work = Path(tmp)
            out_dir = work / "apply"
            override_path: Path | None = None
            if site_override is not None:
                override_path = work / "site-override.json"
                override_path.write_text(json.dumps(site_override), encoding="utf-8")
            cmd = [
                sys.executable,
                "-m",
                ENGINE_CLI_MODULE,
                "--artifact",
                str(Path(artifact_path).resolve()),
                "--case-dir",
                str(Path(case_dir).resolve()),
                "--out",
                str(out_dir),
                "--parameters",
                json.dumps(effective_parameters),
            ]
            if override_path is not None:
                cmd += ["--site-override-file", str(override_path)]
            try:
                proc = subprocess.run(
                    cmd,
                    cwd=str(ROOT),
                    capture_output=True,
                    text=True,
                    timeout=timeout_seconds,
                )
            except subprocess.TimeoutExpired:
                rebuilt = _failure_rebuilt(
                    status="timeout",
                    error_code="rebuild_timeout",
                    error=f"engine CLI timed out after {timeout_seconds} seconds",
                    returncode=None,
                    timeout_seconds=timeout_seconds,
                )
            except OSError as exc:
                rebuilt = _failure_rebuilt(
                    status="subprocess_error",
                    error_code="rebuild_subprocess_error",
                    error=f"{type(exc).__name__}: {exc}"[:300],
                    returncode=None,
                    timeout_seconds=timeout_seconds,
                )
            else:
                rebuilt = _evaluate_engine_run(
                    proc=proc,
                    out_dir=out_dir,
                    supplied_candidate=supplied_candidate,
                    supplied_manifest=supplied_manifest,
                    timeout_seconds=timeout_seconds,
                )
    except Exception as exc:  # noqa: BLE001 - fail closed with explicit diagnostics
        rebuilt = _failure_rebuilt(
            status="input_error",
            error_code="rebuild_diagnostic_error",
            error=f"{type(exc).__name__}: {exc}"[:300],
            returncode=None,
            timeout_seconds=timeout_seconds,
        )
    return _apply_rebuilt_diagnostic(result, diagnostic, rebuilt)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="S1.1 contract compliance check")
    parser.add_argument("--case-dir", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--artifact", type=Path, default=None)
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args(argv)
    result = check_candidate(
        case_dir=args.case_dir,
        candidate_path=args.candidate,
        manifest_path=args.manifest,
        artifact_path=args.artifact,
        rebuild=args.rebuild,
    )
    print(json.dumps(result, indent=1))
    return 0 if result["compliant"] else 1


def __getattr__(name: str) -> object:
    """Forward historical helper attributes (e.g. constants) to the M3 module."""
    return getattr(_m3, name)


if __name__ == "__main__":
    raise SystemExit(main())
