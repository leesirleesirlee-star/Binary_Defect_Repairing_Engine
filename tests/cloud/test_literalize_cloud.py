"""Cloud-native full V0-V4 acceptance for the replace mechanism (#150).

Runs the real format-string-01 fixture on the disposable x86-64 runner:
applies the literalize_format replace (constant "%s" literal at the
fprintf call site), executes the original and the candidate natively, and
asks the deterministic verifier to judge the observations. The original
crashes on "%s"/"%n" (SIGSEGV); the candidate prints the input unchanged
to stderr and exits 0, matching the frozen contract.

Run only under ``pytest -m guest tests/cloud`` (cloud-acceptance.yml); the
local conftest ignores this file.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from pipeline.repair.apply_plan import apply_literalize
from pipeline.repair.plan_v2 import load_fixture
from pipeline.verify.canonical import argv_sha256
from pipeline.verify.multiclass import verify_candidate

pytestmark = pytest.mark.guest

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "schemas"
NOW = "2026-12-13T00:00:00Z"
FIXTURE = "fixtures/format-string-01"

#: Same golden as tests/repair/test_literalize.py: the deterministic
#: replace candidate (e8 redirect + frozen format_literalize stub).
GOLDEN_CANDIDATE_SHA256 = "a6daa409177dba6c90c020427e2f51169a2d76345228fea9f747d56684d40e80"


def _linux_x86_64_only() -> None:
    if sys.platform != "linux":
        pytest.skip("cloud acceptance executes ELFs only on the Linux runner")
    if platform.machine().lower() not in ("x86_64", "amd64"):
        pytest.skip("the fixture is x86-64 only")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _run(binary: Path, case: dict) -> dict:
    os.chmod(binary, 0o755)
    started = time.monotonic()
    proc = subprocess.run(
        [str(binary), *case["argv"]],
        input=case["stdin"].encode("utf-8"),
        capture_output=True,
        timeout=10,
        check=False,
    )
    elapsed = int((time.monotonic() - started) * 1000)
    signal_name = None
    if proc.returncode < 0:
        signal_name = signal.Signals(-proc.returncode).name
    return {
        "id": case["id"],
        "argv_sha256": argv_sha256(case["argv"]),
        "exit_code": proc.returncode if proc.returncode >= 0 else None,
        "signal": signal_name,
        "stdout_b64": base64.b64encode(proc.stdout).decode("ascii"),
        "stderr_b64": base64.b64encode(proc.stderr).decode("ascii"),
        "duration_ms": elapsed,
        "timed_out": False,
    }


def test_format_string_literalize_full_v0_v4_on_cloud_runner(tmp_path: Path) -> None:
    _linux_x86_64_only()
    fixture = load_fixture(FIXTURE)
    cases = json.loads((fixture.fixture_dir / "cases" / "cases.json").read_text(encoding="utf-8"))
    cases_bytes = (fixture.fixture_dir / "cases" / "cases.json").read_bytes()
    original = fixture.elf_path
    original_bytes = original.read_bytes()

    out = tmp_path / "artifacts"
    result = apply_literalize(FIXTURE, None, out, now=NOW)
    assert result["candidate_sha256"] == GOLDEN_CANDIDATE_SHA256
    assert result["certificate_all_passed"] is True
    candidate = out / "candidate.elf"
    candidate_bytes = candidate.read_bytes()
    manifest = json.loads((out / "edit-manifest.json").read_text(encoding="utf-8"))

    # Honest baseline: the original crashes on both invalid inputs.
    original_observations = {"cases": [_run(original, case) for case in cases["cases"]]}
    for row in original_observations["cases"]:
        if row["id"] in ("invalid-percent-s", "invalid-percent-n"):
            assert row["signal"] == "SIGSEGV"

    observations = {
        "schema_version": 1,
        "binary": {"path": "candidate.elf", "sha256": _sha(candidate_bytes)},
        "environment": {
            "uname": " ".join(platform.uname()),
            "kernel": platform.release(),
            "libc": platform.libc_ver()[0] + " " + platform.libc_ver()[1],
        },
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "cases": [_run(candidate, case) for case in cases["cases"]],
    }

    verdict = verify_candidate(
        contract=fixture.contract,
        contract_sha256=fixture.contract_sha256,
        cases=cases,
        cases_bytes=cases_bytes,
        fixture_manifest=fixture.manifest,
        manifest=manifest,
        original_bytes=original_bytes,
        candidate_bytes=candidate_bytes,
        observations=observations,
        now=NOW,
    )
    schema = json.loads((SCHEMAS / "VerdictV1.schema.json").read_text(encoding="utf-8"))
    assert not list(Draft202012Validator(schema).iter_errors(verdict))
    statuses = {row["id"]: row["status"] for row in verdict["criteria"]}
    assert statuses["V0-identity"] == "pass"
    assert statuses["V1-structure"] == "pass"
    assert statuses["V2-valid-behaviour"] == "pass"
    assert statuses["V3-invalid-response"] == "pass"
    assert statuses["V4-static-certificate"] == "pass"
    assert verdict["verdict"] == "verified_against_stated_criteria"
    print(json.dumps({"verdict": verdict["verdict"], "criteria": statuses}, sort_keys=True))
