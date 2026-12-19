"""Live guest replay of a verified B-line case for the GUI pipeline card.

The GUI's frozen-registry path verifies the stack fixture only. This module
gives the conversation console a second, honest path: a B-line case that was
already verified by the real pipeline (apply -> guest -> case oracle) is
re-run here -- the guest executes the original and the recorded candidate, and
the case oracle compares both against the frozen expectations. The verdict is
recomputed from the fresh guest observations; nothing is fabricated.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import subprocess
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "benchmark" / "b-line" / "cases"
GUEST_RUNNER = ROOT / "benchmark" / "b-line" / "tools" / "bline_guest_run.py"
RUN_ROOT = ROOT / "var" / "gui-runs"

# Cases where a fresh live authoring is reliable enough to run AI live end to end
# from the GUI; every other verified case is replayed with a real guest re-run.
LIVE_CASES = {
    "juliet-cwe121-CWE129_fgets-01",
    "juliet-cwe121-CWE129_fscanf-01",
    "juliet-cwe125-CWE129_fgets-01",
    "juliet-cwe125-CWE129_fscanf-01",
    "juliet-cwe122-c_CWE129_fgets-01",
    "juliet-cwe122-c_CWE129_fscanf-01",
    "cwe476-null-deref-argv-01",
    "cwe476-null-deref-stderr-01",
}

_VERIFIED_ROWS = {
    "juliet-cwe121-CWE129_fgets-01": (),
    "juliet-cwe121-CWE129_fscanf-01": (),
    "juliet-cwe122-c_CWE129_fgets-01": (),
    "juliet-cwe122-c_CWE129_fscanf-01": (),
    "juliet-cwe125-CWE129_fgets-01": (),
    "juliet-cwe125-CWE129_fscanf-01": (),
    "cwe416-uaf-argv-01": (),
    "cwe476-null-deref-argv-01": (),
    "cwe476-null-deref-stderr-01": (),
}
VERIFIED_CANDIDATES = {
    case_id: f"benchmark/b-line/demo-kit/bline-verified/{case_id}/candidate.elf"
    for case_id in _VERIFIED_ROWS
}
VERIFIED_MANIFESTS = {
    case_id: f"benchmark/b-line/demo-kit/bline-verified/{case_id}/edit-manifest.json"
    for case_id in _VERIFIED_ROWS
}


class ReplayError(RuntimeError):
    pass


def _sha_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def case_index() -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    for case_dir in sorted(CORPUS.iterdir()):
        if not case_dir.is_dir():
            continue
        case_id = case_dir.name
        if case_id not in VERIFIED_CANDIDATES:
            continue
        binary = case_dir / "vuln.elf"
        cases = case_dir / "cases" / "cases.json"
        if binary.is_file() and cases.is_file():
            index[_sha_file(binary)] = {"case_id": case_id, "dir": case_dir}
    return index


def live_supported(case_id: str) -> bool:
    return case_id in LIVE_CASES


def case_for_binary(sha256: str) -> dict[str, Any] | None:
    return case_index().get(sha256)


def _guest_sh(limactl: str, vm: str, script: str, timeout: float) -> str:
    proc = subprocess.run(
        [limactl, "shell", vm, "--", "bash", "-lc", script],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0:
        raise ReplayError("guest command failed: " + (proc.stderr or proc.stdout)[-400:])
    return proc.stdout or ""


def _guest_script(case_dir: Path, elf: Path, guest_dir: str) -> str:
    runner = GUEST_RUNNER.read_text(encoding="utf-8")
    encode = (
        "python3 -c 'import base64,sys; print(base64.b64encode(open(sys.argv[1],"
        + chr(34)
        + "rb"
        + chr(34)
        + ").read()).decode())' "
        + guest_dir
        + "/observation.json"
    )
    parts = [
        "set -euo pipefail",
        "rm -rf " + guest_dir,
        "mkdir -p " + guest_dir,
        "cat > " + guest_dir + "/runner.py <<'RUNNER_EOF'",
        runner,
        "RUNNER_EOF",
        "cp " + str(elf) + " " + guest_dir + "/binary.elf",
        "python3 "
        + guest_dir
        + "/runner.py --fixture "
        + str(case_dir)
        + " --out "
        + guest_dir
        + "/observation.json --elf "
        + guest_dir
        + "/binary.elf",
        "echo BEGIN_OBS",
        encode,
        "echo END_OBS",
    ]
    return chr(10).join(parts)


def _observation(
    limactl: str, vm: str, case_dir: Path, elf: Path, work: str, timeout: float
) -> dict[str, Any]:
    guest_dir = "/tmp/" + work
    out = _guest_sh(limactl, vm, _guest_script(case_dir, elf, guest_dir), timeout)
    start = out.find("BEGIN_OBS")
    end = out.find("END_OBS", start)
    if start < 0 or end < 0:
        raise ReplayError("guest observation markers missing")
    payload = "".join(out[start + len("BEGIN_OBS") : end].split())
    try:
        return json.loads(base64.b64decode(payload, validate=True).decode("utf-8"))
    except (binascii.Error, ValueError) as exc:
        raise ReplayError("invalid guest observation: " + str(exc)) from exc


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _case_checks(expected: dict[str, Any], observed: dict[str, Any]) -> list[dict[str, Any]]:
    if expected.get("crash_or_undefined"):
        # The frozen contract for a failing case says the original may crash or
        # behave undefined; any observation satisfies it. The candidate side is
        # still compared literally against its expected bytes.
        return [
            {
                "id": "crash_or_undefined_accepted",
                "passed": True,
                "observed_exit_code": observed.get("exit_code"),
            }
        ]
    if expected.get("signal"):
        # A failing case may freeze a signal expectation (e.g. SIGSEGV).
        expected_signal = str(expected.get("signal"))
        return [
            {
                "id": "signal_matches",
                "passed": (observed.get("signal") or "") == expected_signal,
                "expected_signal": expected_signal,
                "observed_signal": observed.get("signal"),
            }
        ]
    return [
        {
            "id": "exit_code_matches",
            "passed": int(observed.get("exit_code", -999)) == int(expected.get("exit_code", -999)),
        },
        {
            "id": "stdout_matches",
            "passed": (observed.get("stdout_b64") or "") == _b64(str(expected.get("stdout", ""))),
        },
        {
            "id": "stderr_matches",
            "passed": (observed.get("stderr_b64") or "") == _b64(str(expected.get("stderr", ""))),
        },
    ]


def _verify_frozen_bindings(case_id: str, case_dir: Path, candidate_path: Path) -> dict[str, Any]:
    """Fail closed unless frozen replay files match the frozen edit manifest."""
    manifest_rel = VERIFIED_MANIFESTS.get(case_id)
    if not manifest_rel or not (ROOT / manifest_rel).is_file():
        raise ReplayError("frozen replay manifest missing")
    manifest = json.loads((ROOT / manifest_rel).read_text(encoding="utf-8"))
    if manifest.get("case_id") != case_id:
        raise ReplayError("frozen replay binding mismatch: case_id")
    if _sha_file(candidate_path) != manifest.get("candidate_sha256"):
        raise ReplayError("frozen replay binding mismatch: candidate_sha256")
    if _sha_file(case_dir / "vuln.elf") != manifest.get("original_sha256"):
        raise ReplayError("frozen replay binding mismatch: original_sha256")
    contract = case_dir / "contract.json"
    if not contract.is_file() or _sha_file(contract) != manifest.get("contract_sha256"):
        raise ReplayError("frozen replay binding mismatch: contract_sha256")
    fixture_manifest = case_dir / "fixture-manifest.json"
    if not fixture_manifest.is_file() or _sha_file(fixture_manifest) != manifest.get(
        "fixture_manifest_sha256"
    ):
        raise ReplayError("frozen replay binding mismatch: fixture_manifest_sha256")
    frozen_cases = json.loads(fixture_manifest.read_text(encoding="utf-8"))
    if _sha_file(case_dir / "cases" / "cases.json") != frozen_cases.get("cases_sha256"):
        raise ReplayError("frozen replay binding mismatch: cases_sha256")
    return manifest


def run_replay(
    limactl: str = "limactl",
    vm: str = "binaryrepair",
    timeout: float = 240.0,
    case_id: str | None = None,
) -> dict[str, Any]:
    RUN_ROOT.mkdir(parents=True, exist_ok=True)
    run_id = uuid.uuid4().hex[:12]
    run_dir = RUN_ROOT / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    selected = (
        {case_id: VERIFIED_CANDIDATES[case_id]}
        if case_id in VERIFIED_CANDIDATES
        else VERIFIED_CANDIDATES
    )
    for case_id, candidate_rel in selected.items():
        case_dir = CORPUS / case_id
        candidate_path = ROOT / candidate_rel
        if not (case_dir.is_dir() and candidate_path.is_file()):
            continue
        frozen = json.loads((case_dir / "cases" / "cases.json").read_text(encoding="utf-8"))
        _verify_frozen_bindings(case_id, case_dir, candidate_path)
        original = _observation(
            limactl, vm, case_dir, case_dir / "vuln.elf", "br-gui-orig-" + run_id, timeout
        )
        candidate = _observation(
            limactl, vm, case_dir, candidate_path, "br-gui-cand-" + run_id, timeout
        )
        orig_by_id = {row.get("id"): row for row in original.get("cases", [])}
        cand_by_id = {row.get("id"): row for row in candidate.get("cases", [])}
        cases_payload: list[dict[str, Any]] = []
        all_pass = True
        for case in frozen.get("cases", []):
            cid = case.get("id")
            orig_checks = _case_checks(case.get("expected_original", {}), orig_by_id.get(cid, {}))
            cand_checks = _case_checks(case.get("expected_candidate", {}), cand_by_id.get(cid, {}))
            ok = all(c["passed"] for c in orig_checks + cand_checks)
            all_pass = all_pass and ok
            cases_payload.append(
                {
                    "id": cid,
                    "kind": case.get("kind"),
                    "status": "pass" if ok else "fail",
                    "checks": [
                        {"id": "original_" + check["id"], "passed": check["passed"]}
                        for check in orig_checks
                    ]
                    + [
                        {"id": "candidate_" + check["id"], "passed": check["passed"]}
                        for check in cand_checks
                    ],
                }
            )
        _verify_frozen_bindings(case_id, case_dir, candidate_path)
        candidate_bytes = candidate_path.read_bytes()
        (run_dir / "candidate.elf").write_bytes(candidate_bytes)
        manifest_rel = VERIFIED_MANIFESTS.get(case_id)
        if manifest_rel and (ROOT / manifest_rel).is_file():
            (run_dir / "edit-manifest.json").write_bytes((ROOT / manifest_rel).read_bytes())
        verdict = {
            "schema_version": 1,
            "fixture_id": case_id,
            "evidence_class": "legacy_replay_evidence",
            "claim_status": "unverified",
            "verdict": "verified" if all_pass else "rejected",
            "cases": cases_payload,
            "coverage": {
                "original_executed": True,
                "candidate_executed": True,
                "guest": vm,
                "cases": len(cases_payload),
            },
            "resources": {
                "original_sha256": _sha_file(case_dir / "vuln.elf"),
                "candidate_sha256": _sha_bytes(candidate_bytes),
            },
        }
        canonical = json.dumps(verdict, sort_keys=True, separators=(",", ":"))
        verdict["result_sha256"] = _sha_bytes(canonical.encode("utf-8"))
        (run_dir / "verdict.json").write_text(
            json.dumps(verdict, ensure_ascii=False, indent=1), encoding="utf-8"
        )
        return {"run_id": run_id, "verdict": verdict, "run_dir": str(run_dir)}
    raise ReplayError("no verified replay case is available")


def artifact_path(run_id: str, name: str) -> Path | None:
    if not run_id or not run_id.isalnum():
        return None
    allowed = {
        "candidate.elf",
        "edit-manifest.json",
        "verdict.json",
        "strategy-artifact.json",
        "strategy-manifest.json",
    }
    if name not in allowed:
        return None
    path = RUN_ROOT / run_id / name
    return path if path.is_file() else None
