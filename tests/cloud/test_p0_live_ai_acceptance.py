"""P0 live-AI + GitHub-cloud + independent-verifier acceptance (#356/#357).

Runs ONLY on the GitHub Actions Ubuntu x86_64 runner (native ELF execution).
For each of the seven runnable fixtures it executes the original and the
committed real-live-AI candidate, then invokes the deterministic independent
verifier CLI and requires verified_against_stated_criteria. Evidence is written
under var/cloud-acceptance/p0-live-ai/ (uploaded by cloud-acceptance.yml) with
the GitHub workflow/run identity, artifact hashes, provider metadata and
verdict criteria.

The candidates were produced by real provider calls (no mock transport);
see tests/cloud/p0_live_ai_2026-12-18/README.md and live-ai.json for provenance
and limitations (over-read run_auto response hash/provider request id are not
stored by the existing tools; failure history is retained).
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "tests" / "cloud" / "p0_live_ai_2026-12-18"
ARTIFACT_ROOT = ROOT / "var" / "cloud-acceptance" / "p0-live-ai"
FIXTURES = (
    "null-deref-01",
    "stack-overflow-01",
    "heap-overflow-01",
    "over-read-01",
    "format-string-01",
    "double-free-01",
    "use-after-free-01",
)
#: Still pending live-AI cloud verification; actual outcome is recorded honestly.
PENDING_FIXTURES = frozenset()

pytestmark = [
    pytest.mark.guest,
    pytest.mark.skipif(
        os.environ.get("GITHUB_ACTIONS") != "true"
        or sys.platform != "linux"
        or platform.machine() != "x86_64",
        reason="P0 live-AI cloud acceptance runs only on the GitHub x86_64 runner",
    ),
]


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _run(args: list[str], *, allow: tuple[int, ...] = (0,), timeout: int = 180) -> dict:
    proc = subprocess.run(
        [sys.executable, *args],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if proc.returncode not in allow:
        raise AssertionError(
            f"command failed ({proc.returncode}): {args}\n"
            + (proc.stdout[-800:] + "\n" + proc.stderr[-800:])
        )
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    if not lines:
        return {}
    try:
        return json.loads(lines[-1])
    except ValueError:
        return {}


def _github_identity() -> dict:
    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    return {
        "workflow": os.environ.get("GITHUB_WORKFLOW", ""),
        "run_id": run_id,
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", ""),
        "sha": os.environ.get("GITHUB_SHA", ""),
        "ref": os.environ.get("GITHUB_REF", ""),
        "repository": repo,
        "run_url": (f"{server}/{repo}/actions/runs/{run_id}" if repo and run_id else None),
    }


def _cloud_evidence_dir() -> Path:
    path = ARTIFACT_ROOT
    path.mkdir(parents=True, exist_ok=True)
    return path


@pytest.mark.parametrize("fixture_id", FIXTURES)
def test_p0_live_ai_candidate_is_verified_on_github_cloud(fixture_id: str, tmp_path: Path) -> None:
    data = DATA / fixture_id
    meta = _load(data / "live-ai.json")
    fixture = ROOT / "fixtures" / fixture_id
    original = fixture / "vuln.elf"
    candidate = data / "candidate.elf"
    manifest = data / "edit-manifest.json"
    assert original.is_file() and candidate.is_file() and manifest.is_file()
    assert _sha(original) == meta["original_sha256"] == _sha(fixture / "vuln.elf")
    assert _sha(candidate) == meta["candidate_sha256"]
    assert _sha(manifest) == meta["manifest_sha256"]
    assert meta["live_model_call"] is True and meta["mock_transport"] is False
    assert meta.get("prompt_sha256")
    assert meta.get("model")
    assert manifest.suffix == ".json"

    work = tmp_path / fixture_id
    work.mkdir(parents=True, exist_ok=True)
    original_obs = work / "original-observations.json"
    candidate_obs = work / "candidate-observations.json"
    verdict_path = work / "verdict.json"
    _run(["guest/run_cases.py", "--fixture", str(fixture), "--out", str(original_obs)], timeout=120)
    _run(
        [
            "guest/run_cases.py",
            "--fixture",
            str(fixture),
            "--elf",
            str(candidate),
            "--out",
            str(candidate_obs),
        ],
        timeout=120,
    )
    verify_command = [
        "-m",
        "pipeline.verify.verdict",
        "--contract",
        str(fixture / "contract.json"),
        "--cases",
        str(fixture / "cases" / "cases.json"),
        "--observations",
        str(candidate_obs),
        "--manifest",
        str(manifest),
        "--original-elf",
        str(original),
        "--candidate-elf",
        str(candidate),
        "--out",
        str(verdict_path),
    ]
    if fixture_id != "stack-overflow-01":
        verify_command[2:2] = ["--fixture-dir", str(fixture)]
    _run(
        verify_command,
        allow=(0, 1, 2),
        timeout=180,
    )
    assert verdict_path.is_file(), "verifier did not write a verdict"
    verdict = _load(verdict_path)
    statuses = {row["id"]: row["status"] for row in verdict.get("criteria", [])}
    verified = verdict.get("verdict") == "verified_against_stated_criteria"
    if verified:
        required_criteria = [
            "V0-identity",
            "V1-structure",
            "V2-valid-behaviour",
            "V3-invalid-response",
            ("V4-boundary" if fixture_id == "stack-overflow-01" else "V4-static-certificate"),
        ]
        for criterion in required_criteria:
            assert statuses.get(criterion) == "pass", (fixture_id, criterion, statuses)
    elif fixture_id not in PENDING_FIXTURES:
        raise AssertionError(
            (fixture_id, verdict.get("verdict"), verdict.get("limitations"), statuses)
        )

    out = _cloud_evidence_dir()
    evidence = {
        "schema_version": 1,
        "fixture_id": fixture_id,
        "live_model_call": True,
        "mock_transport": False,
        "provider": meta.get("provider"),
        "model": meta.get("model"),
        "prompt_sha256": meta.get("prompt_sha256"),
        "response_sha256": meta.get("response_sha256"),
        "response_sha256_note": meta.get("response_sha256_note"),
        "plan_id": meta.get("plan_id"),
        "action": meta.get("action"),
        "original_sha256": _sha(original),
        "candidate_sha256": _sha(candidate),
        "manifest_sha256": _sha(manifest),
        "contract_sha256": _sha(fixture / "contract.json"),
        "cases_sha256": _sha(fixture / "cases" / "cases.json"),
        "fixture_manifest_sha256": _sha(fixture / "fixture-manifest.json"),
        "verdict": verdict.get("verdict"),
        "criteria": statuses,
        "verdict_sha256": verdict.get("verdict_sha256"),
        "verdict_produced_at": verdict.get("produced_at"),
        "limitations": verdict.get("limitations", []),
        "github": _github_identity(),
        "runner": {
            "platform": sys.platform,
            "machine": platform.machine(),
            "uname": " ".join(platform.uname()),
            "python": sys.version.split()[0],
        },
        "observed_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    (out / f"{fixture_id}.json").write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    shutil.copy2(candidate_obs, out / f"{fixture_id}-candidate-observations.json")
    shutil.copy2(verdict_path, out / f"{fixture_id}-verdict.json")
    shutil.copy2(manifest, out / f"{fixture_id}-edit-manifest.json")
    if not verified:
        pytest.xfail(
            f"P0 live-AI cloud verification pending for {fixture_id}: "
            f"verdict={verdict.get('verdict')} limitations={verdict.get('limitations')}"
        )



def test_p0_live_ai_cloud_summary() -> None:
    """Write a summary artifact for all seven fixtures (runs after parametrized tests)."""
    out = _cloud_evidence_dir()
    rows = []
    for fixture_id in FIXTURES:
        path = out / f"{fixture_id}.json"
        if not path.is_file():
            rows.append({"fixture_id": fixture_id, "status": "missing"})
            continue
        doc = _load(path)
        rows.append(
            {
                "fixture_id": fixture_id,
                "status": (
                    "verified"
                    if doc.get("verdict") == "verified_against_stated_criteria"
                    else "pending"
                ),
                "candidate_sha256": doc.get("candidate_sha256"),
                "original_sha256": doc.get("original_sha256"),
                "verdict": doc.get("verdict"),
                "criteria": doc.get("criteria"),
                "live_model_call": doc.get("live_model_call"),
                "prompt_sha256": doc.get("prompt_sha256"),
                "response_sha256": doc.get("response_sha256"),
                "github_run_id": (doc.get("github") or {}).get("run_id"),
                "workflow": (doc.get("github") or {}).get("workflow"),
            }
        )
    summary = {
        "schema_version": 1,
        "github": _github_identity(),
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "fixtures": rows,
        "verified_count": sum(1 for row in rows if row.get("status") == "verified"),
        "pending_fixtures": sorted(
            row["fixture_id"] for row in rows if row.get("status") != "verified"
        ),
        "all_verified": len(rows) == len(FIXTURES)
        and all(row.get("status") == "verified" for row in rows),
        "scope_note": (
            "Verified only within each fixture's frozen Contract, CaseSet, Oracle and proof scope; "
            "not a whole-program or production SUPPORTED claim."
        ),
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    assert len(rows) == len(FIXTURES) and all(
        row.get("status") in {"verified", "pending"} for row in rows
    )
    assert summary["verified_count"] + len(summary["pending_fixtures"]) == len(FIXTURES)
    assert summary["pending_fixtures"] == sorted(PENDING_FIXTURES)
    assert summary["verified_count"] == len(FIXTURES) - len(PENDING_FIXTURES)
    assert summary["all_verified"] is True
