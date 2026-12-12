"""Cloud-only B-line real-valgrind evidence capture (T-D cloud-C, issue #126).

Runs ONLY on the GitHub Actions x86_64 Linux runner (native x86-64); the local
macOS host auto-skips it.  The Lima guest is aarch64, where a real x86-64
valgrind cannot run (measured: valgrind-amd64 under qemu-x86_64 aborts with an
internal MAPERR SIGSEGV), so this cloud job is the authoritative place to run
valgrind on the x86-64 target ELFs themselves.

For every selected prepared case the frozen invalid/PoC trigger is replayed
under valgrind, and the real report is written where the offline sweep can
consume it:

    benchmark/b-line/summary/cloud-valgrind/<case_id>/report.txt
    benchmark/b-line/summary/cloud-valgrind/<case_id>/valgrind.json
    benchmark/b-line/summary/cloud-valgrind/index.json

and mirrored for the CI artifact (cloud-acceptance.yml uploads only
var/cloud-acceptance/):

    var/cloud-acceptance/bline-valgrind/<case_id>/{report.txt,valgrind.json,stderr.txt}
    var/cloud-acceptance/bline-valgrind/index.json
    var/cloud-acceptance/bline-valgrind-summary.jsonl   (one JSON line per case)

Consumption:

    "$V" benchmark/b-line/tools/run_bline_sweep.py \
        --sanitizer-mode record --planner auto --out benchmark/b-line/summary

(record mode prefers benchmark/b-line/summary/cloud-valgrind/<case_id>/.)
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

BLINE = ROOT / "benchmark" / "b-line"
OUT = ROOT / "benchmark" / "b-line" / "summary" / "cloud-valgrind"
#: CI artifact staging: cloud-acceptance.yml uploads only var/cloud-acceptance/,
#: so every per-case evidence file is mirrored there (the workspace itself is
#: not downloadable, and pytest capture hides passing tests' stdout).
ARTIFACT_ROOT = ROOT / "var" / "cloud-acceptance" / "bline-valgrind"
ARTIFACT_JSONL = ROOT / "var" / "cloud-acceptance" / "bline-valgrind-summary.jsonl"

#: Juliet supported cases whose defect site is a store/load on an index, i.e.
#: exactly the shapes the aarch64-native valgrind fallback could not route.
JULIET_INDEX_CASES = (
    "juliet-cwe121-CWE129_fgets-01",
    "juliet-cwe121-CWE129_fscanf-01",
    "juliet-cwe122-c_CWE129_fgets-01",
    "juliet-cwe122-c_CWE129_fscanf-01",
    "juliet-cwe125-CWE129_fgets-01",
    "juliet-cwe125-CWE129_fscanf-01",
)
CVE_CASE = "CVE-2021-3156"
TRIGGER_KINDS = ("invalid", "poc")

pytestmark = [
    pytest.mark.guest,
    pytest.mark.skipif(
        os.environ.get("GITHUB_ACTIONS") != "true"
        or sys.platform != "linux"
        or platform.machine() != "x86_64",
        reason="B-line real-valgrind evidence runs only on the GitHub x86_64 runner",
    ),
]


def _ensure_valgrind() -> str:
    found = shutil.which("valgrind")
    if found:
        return found
    subprocess.run(
        ["sudo", "apt-get", "update", "-qq"], check=True, capture_output=True, timeout=300
    )
    subprocess.run(
        ["sudo", "apt-get", "install", "-y", "-qq", "valgrind"],
        check=True,
        capture_output=True,
        timeout=300,
    )
    found = shutil.which("valgrind")
    assert found, "valgrind could not be installed on the CI runner"
    return found


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _trigger(cases_doc: dict) -> dict:
    for case in cases_doc.get("cases", []):
        if case.get("kind") in TRIGGER_KINDS:
            return {
                "case_id": case.get("id"),
                "kind": case.get("kind"),
                "argv": list(case.get("argv") or []),
                "stdin": case.get("stdin") or "",
                "env": dict(case.get("env") or {}),
            }
    raise AssertionError("case set has no invalid/poc trigger")


def _valgrind_command(valgrind: str, elf: Path) -> list[str]:
    """Return the valgrind command; the report is captured from the streams.

    Deliberately no `--log-file`: in the cloud run the process executed but the
    `--log-file` artifact came back empty, so the report is taken from the
    subprocess stderr (where valgrind writes its memcheck report by default)
    and stdout is kept as well. This keeps the report attached to the exact
    process we observed.
    """
    return [
        valgrind,
        "--tool=memcheck",
        "--error-exitcode=99",
        "--leak-check=no",
        "--track-origins=no",
        "--",
        str(elf),
    ]


def _run_and_store(
    case_id: str,
    cases_doc: dict,
    *,
    elf: Path,
    argv0: str | None = None,
    clean_env: dict | None = None,
    cwd: str | None = None,
    use_sudo: bool = False,
) -> dict:
    """Run valgrind on elf with the frozen trigger and store the report."""
    valgrind = _ensure_valgrind()
    trigger = _trigger(cases_doc)
    OUT.mkdir(parents=True, exist_ok=True)
    out_dir = OUT / case_id
    out_dir.mkdir(parents=True, exist_ok=True)
    command = _valgrind_command(valgrind, elf)
    command = command[:-1] + (
        [argv0, *trigger["argv"]] if argv0 is not None else [str(elf), *trigger["argv"]]
    )
    child_env = dict(os.environ)
    if clean_env is not None:
        child_env = dict(clean_env)
    child_env.update(trigger["env"])
    if use_sudo:
        command = (
            ["sudo", "-n", "env", "-i"]
            + [key + "=" + value for key, value in sorted((clean_env or {}).items())]
            + command
        )
    started = time.monotonic()
    try:
        proc = subprocess.run(
            command,
            # text=True requires a str input (bytes would raise
            # "AttributeError: 'bytes' object has no attribute 'encode'");
            # the frozen trigger stdin is a str, so pass it through as text.
            # This single call serves both the direct and the sudo branch.
            input=trigger["stdin"],
            capture_output=True,
            text=True,
            timeout=180,
            cwd=cwd,
            env=None if use_sudo else child_env,
            check=False,
        )
        exit_code = proc.returncode
        stdout, stderr = proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        exit_code = None
        stdout, stderr = "", "valgrind run timed out after 180s"
    wall = round(time.monotonic() - started, 3)
    stdout = stdout or ""
    stderr = stderr or ""
    # valgrind writes its memcheck report to stderr; stdout (target output) is
    # appended so nothing observed is lost. report.txt therefore always carries
    # whatever the process produced, even if an external log file came back
    # empty in a CI environment.
    report_parts = []
    if stderr.strip():
        report_parts.append(stderr)
    if stdout.strip():
        report_parts.append("--- target stdout ---" + chr(10) + stdout)
    report = chr(10).join(report_parts)
    stderr_head_500 = stderr[:500]

    from pipeline.verify.sanitizer import classify_report

    finding = classify_report(report) if report.strip() else None
    document = {
        "schema_version": 1,
        "case_id": case_id,
        "corpus": "cve" if case_id == CVE_CASE else "juliet",
        "target_elf": str(elf),
        "target_elf_sha256": hashlib.sha256(elf.read_bytes()).hexdigest(),
        "trigger": trigger,
        "trigger_summary": {
            "case_id": trigger.get("case_id"),
            "kind": trigger.get("kind"),
            "argv": list(trigger.get("argv") or []),
            "stdin_len": len(trigger.get("stdin") or ""),
            "stdin_preview": (trigger.get("stdin") or "")[:80],
            "env_keys": sorted((trigger.get("env") or {}).keys()),
        },
        "argv0": argv0,
        "clean_env_keys": sorted((clean_env or {}).keys()),
        "cwd": cwd,
        "use_sudo": use_sudo,
        "command_argv": command,
        "exit_code": exit_code,
        "wall_seconds": wall,
        "report_origin": "valgrind stderr + target stdout (no --log-file)",
        "stderr_head_500": stderr_head_500,
        "stdout_excerpt": stdout[-1000:],
        "stderr_excerpt": stderr[-1000:],
        "finding": finding,
        "report_bytes": len(report.encode("utf-8")),
        "report_sha256": hashlib.sha256(report.encode("utf-8")).hexdigest(),
        "runner": {
            "uname": " ".join(platform.uname()),
            "python": sys.version.split()[0],
            "valgrind": subprocess.run(
                [valgrind, "--version"], capture_output=True, text=True, check=False
            ).stdout.strip(),
            "github_run_id": os.environ.get("GITHUB_RUN_ID"),
            "github_sha": os.environ.get("GITHUB_SHA"),
        },
    }
    (out_dir / "report.txt").write_text(report, encoding="utf-8")
    (out_dir / "stderr.txt").write_text(stderr, encoding="utf-8")
    (out_dir / "stdout.txt").write_text(stdout, encoding="utf-8")
    (out_dir / "valgrind.json").write_text(
        json.dumps(document, indent=2, sort_keys=True) + chr(10), encoding="utf-8"
    )
    return document


def _case_log_payload(document: dict) -> dict:
    """Return the one JSON object logged per case (shared by stdout and JSONL)."""
    finding = document.get("finding") or {}
    report_bytes = document.get("report_bytes") or 0
    return {
        "case_id": document.get("case_id"),
        "valgrind_exit_code": document.get("exit_code"),
        "error_kind": finding.get("error_kind"),
        "defect_class": finding.get("defect_class"),
        "report_bytes": report_bytes,
        "trigger": document.get("trigger_summary"),
        "report_origin": document.get("report_origin"),
        "stderr_head_500": document.get("stderr_head_500") if report_bytes == 0 else None,
        "index_summary": {
            "sanitizer": finding.get("sanitizer"),
            "status": finding.get("status"),
            "report_sha256": document.get("report_sha256"),
            "report_file": str((OUT / str(document.get("case_id"))) / "report.txt"),
            "valgrind_json": str((OUT / str(document.get("case_id"))) / "valgrind.json"),
        },
    }


def _mirror_case_evidence(document: dict) -> None:
    """Mirror one case's evidence into var/cloud-acceptance/ for the CI artifact.

    cloud-acceptance.yml uploads only var/cloud-acceptance/, so the per-case
    report files and a JSONL summary line are copied there in addition to the
    in-workspace benchmark/b-line/summary/cloud-valgrind/ output. This makes the
    evidence downloadable as the cloud-acceptance-evidence artifact even though
    the CI workspace itself is not retrievable.
    """
    case_id = str(document.get("case_id"))
    source = OUT / case_id
    mirror = ARTIFACT_ROOT / case_id
    mirror.mkdir(parents=True, exist_ok=True)
    for name in ("report.txt", "valgrind.json", "stderr.txt", "stdout.txt"):
        path = source / name
        if path.is_file():
            shutil.copy2(path, mirror / name)
    ARTIFACT_JSONL.parent.mkdir(parents=True, exist_ok=True)
    with ARTIFACT_JSONL.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(_case_log_payload(document), sort_keys=True) + chr(10))


def _log_case_line(document: dict) -> None:
    """Print one JSON line per case so the CI log carries the evidence summary.

    The line is the same object that is appended to
    var/cloud-acceptance/bline-valgrind-summary.jsonl. Under normal pytest
    capture it may not be visible for passing tests, which is exactly why the
    JSONL artifact mirror exists.
    """
    payload = _case_log_payload(document)
    print("BLINE_CLOUD_VALGRIND " + json.dumps(payload, sort_keys=True), flush=True)


def _assert_report(document: dict) -> None:
    """Assert a non-empty report and, on failure, put the diagnosis in the log."""
    detail = {
        "case_id": document.get("case_id"),
        "exit_code": document.get("exit_code"),
        "command_argv": document.get("command_argv"),
        "trigger": document.get("trigger_summary"),
        "stderr_head_500": document.get("stderr_head_500"),
        "stdout_excerpt": (document.get("stdout_excerpt") or "")[:500],
    }
    assert document["exit_code"] is not None, "valgrind did not run: " + json.dumps(detail)
    assert document["report_bytes"] > 0, (
        "valgrind produced no report (no stderr/stdout): " + json.dumps(detail)
    )
    assert Path(OUT / str(document["case_id"]) / "report.txt").stat().st_size > 0
    assert document["finding"] is not None, "sanitizer router returned no finding: " + json.dumps(
        detail
    )


@pytest.mark.parametrize("case_id", JULIET_INDEX_CASES)
def test_bline_juliet_index_case_valgrind(case_id: str) -> None:
    case_dir = BLINE / "cases" / case_id
    cases_doc = _load_json(case_dir / "cases" / "cases.json")
    elf = case_dir / "vuln.elf"
    assert elf.is_file(), str(elf)
    document = _run_and_store(case_id, cases_doc, elf=elf)
    _mirror_case_evidence(document)
    _log_case_line(document)
    _assert_report(document)


def test_bline_cve_2021_3156_valgrind() -> None:
    """Run valgrind on the frozen sudo target under its cve-cases-v1 contract.

    The frozen execution contract needs euid 0 and argv[0] basename 'sudoedit';
    the target is copied to a temporary directory under that name and valgrind
    is invoked through sudo with a clean environment and cwd /tmp.
    """
    case_dir = BLINE / "cases-cve" / CVE_CASE
    cases_doc = _load_json(case_dir / "cases" / "cases.json")
    execution = cases_doc.get("execution") or {}
    work = Path(tempfile.mkdtemp(prefix="bline-cve-valgrind-"))
    elf = work / "sudoedit"
    shutil.copy2(case_dir / "vuln.elf", elf)
    elf.chmod(0o755)
    clean_env = dict((execution.get("environment") or {}).get("vars") or {})
    document = _run_and_store(
        CVE_CASE,
        cases_doc,
        elf=elf,
        argv0=str(elf),
        clean_env=clean_env,
        cwd=execution.get("cwd") or "/tmp",
        use_sudo=True,
    )
    _mirror_case_evidence(document)
    _log_case_line(document)
    _assert_report(document)


def test_cloud_valgrind_index() -> None:
    """Write the index consumed by the offline sweep (also runs last)."""
    OUT.mkdir(parents=True, exist_ok=True)
    rows = []
    for path in sorted(OUT.glob("*/valgrind.json")):
        document = _load_json(path)
        rows.append(
            {
                "case_id": document.get("case_id"),
                "target_elf_sha256": document.get("target_elf_sha256"),
                "exit_code": document.get("exit_code"),
                "report_sha256": document.get("report_sha256"),
                "report_bytes": document.get("report_bytes"),
                "sanitizer_status": (document.get("finding") or {}).get("status"),
                "sanitizer_error_kind": (document.get("finding") or {}).get("error_kind"),
                "runner": document.get("runner"),
            }
        )
    index = {
        "schema_version": 1,
        "generated_by": "tests/cloud/test_bline_valgrind.py",
        "cases": rows,
        "count": len(rows),
    }
    index_text = json.dumps(index, indent=2, sort_keys=True) + chr(10)
    (OUT / "index.json").write_text(index_text, encoding="utf-8")
    ARTIFACT_ROOT.mkdir(parents=True, exist_ok=True)
    (ARTIFACT_ROOT / "index.json").write_text(index_text, encoding="utf-8")
    assert index["count"] == len(JULIET_INDEX_CASES) + 1, index["count"]
