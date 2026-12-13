#!/usr/bin/env python3
"""B-line per-case driver: sanitizer -> repair -> guest -> verdict -> cost.

One prepared case (a directory under `benchmark/b-line/cases/` or
`benchmark/b-line/cases-cve/`) is driven through the B-line chain:

1. **sanitizer**: produce a real sanitizer report for the case.
   Modes (the guest is aarch64 + qemu-x86_64, so native x86_64 valgrind is
   impossible there -- measured, see summary/SMOKE.md):
     * `native-rebuild` (default for the Lead-ruled option A): recompile the
       same Juliet C source natively (aarch64) in the Lima guest and run the
       real native valgrind through `guest/sanitizer_runner.py`.  The report is
       genuine but comes from a same-source native rebuild, not from the
       x86_64 target itself; that provenance is recorded verbatim in the row.
     * `guest`: run valgrind on the x86_64 target inside the guest (kept for a
       future native x86_64 guest / cloud runner).
     * `record`: use a pre-recorded report at `<case>/sanitizer/report.txt`.
     * `off`: no sanitizer stage (the case becomes unsupported, recorded).
2. **repair**: `scripts/auto_repair.py` (deterministic template path; tokens =
   0) is attempted when the sanitizer report routes to a supported class.  The
   live-provider stage is recorded honestly and never faked: the branch has no
   wired live-plan application for arbitrary real-ELF cases
   (`scripts/auto_repair.py` builds a prompt but applies a deterministic
   template guard; `scripts/run_auto.py --planner live` needs a fixture
   CrashContextV1).  `llm_tokens` stays null unless a real provider call
   produced the candidate.
3. **guest**: run original and candidate observations inside the Lima guest
   (`benchmark/b-line/tools/bline_guest_run.py`, per-case env support).  The
   host never executes an ELF.
4. **verdict**: `pipeline.verify.case_oracle.verify_cases_only` over the frozen
   CaseSetV1 (criteria_source = cases-only).  A VerdictV1 path
   (`pipeline.verify.verdict`) is only used when the case actually carries
   ContractV2 + FixtureManifestV2 + EditManifestV2; real-corpus cases do not.
5. **cost**: `cost.json` with llm_tokens / guest_seconds / rounds.

Per-case evidence is written under `benchmark/b-line/summary/cases/<case_id>/`
(the B-line tools own that directory; `benchmark/b-line/cases/` is read-only
for this task).  Exit codes: 0 case completed (any verdict/outcome), 2 case
could not be loaded (recorded by the sweep as a corpus error).
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.verify.case_oracle import CaseOracleError, verify_cases_only  # noqa: E402
from pipeline.verify.sanitizer import classify_report  # noqa: E402

DEFAULT_NOW = "2026-12-13T00:00:00Z"
DEFAULT_STAGE_ROOT = Path.home() / ".bline-stage"
DEFAULT_OUT_ROOT = ROOT / "benchmark" / "b-line" / "summary" / "cases"
DEFAULT_KEY_FILES = (
    ROOT / "var" / "assistant.key",
    Path("/Users/huageorge/Desktop/二进制2/var/assistant.key"),
)

REQUIRED_CASE_FILES = ("vuln.elf", "cases/cases.json")
OPTIONAL_CASE_FILES = ("contract.json", "fixture-manifest.json")

MARK_SANITIZER = "===BLINE_SANITIZER_B64==="
MARK_OBS_ORIG = "===BLINE_OBS_ORIGINAL_B64==="
MARK_OBS_CAND = "===BLINE_OBS_CANDIDATE_B64==="

OUTCOME_MAP = {
    "verified": "verified",
    "rejected": "rejected",
    "unverified": "unverified",
    "unsupported": "unsupported",
    "error": "error",
}

#: set of trigger kinds that should exercise the defect path
TRIGGER_KINDS = ("invalid", "poc")


class BlineError(RuntimeError):
    """Infrastructure failure: the case cannot produce an honest row."""


class CorpusCaseError(RuntimeError):
    """The prepared case directory is unusable (recorded, never silently scored)."""


# ---------------------------------------------------------------------------
# Deterministic helpers
# ---------------------------------------------------------------------------
def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def load_json(path: Path) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise CorpusCaseError("cannot read " + str(path) + ": " + str(exc)) from exc
    except json.JSONDecodeError as exc:
        raise CorpusCaseError("invalid JSON in " + str(path) + ": " + str(exc)) from exc


def write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + chr(10), encoding="utf-8")


def rel(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(ROOT))
    except ValueError:
        return str(path.resolve())


def tail(text: str, limit: int = 1200) -> str:
    text = (text or "").strip()
    return text if len(text) <= limit else "..." + text[-limit:]


def fraction(numerator: int, denominator: int) -> dict:
    return {
        "numerator": numerator,
        "denominator": denominator,
        "value": round(numerator / denominator, 6) if denominator else None,
    }


# ---------------------------------------------------------------------------
# Guest transport
# ---------------------------------------------------------------------------
def run_host(
    command: list[str], *, timeout: float, cwd: Path | None = None
) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            command,
            cwd=str(cwd or ROOT),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise BlineError("command not found: " + command[0] + " (" + str(exc) + ")") from exc
    except subprocess.TimeoutExpired as exc:
        raise BlineError(
            "host command timed out after " + str(timeout) + "s: " + " ".join(command[:4])
        ) from exc


def guest_sh(
    ctx: dict, script: str, *, timeout: float | None = None
) -> subprocess.CompletedProcess:
    proc = run_host(
        [ctx["limactl"], "shell", ctx["vm"], "--", "bash", "-lc", script],
        timeout=timeout or ctx["guest_timeout"],
    )
    if proc.returncode != 0:
        raise BlineError(
            "limactl shell failed (exit "
            + str(proc.returncode)
            + "): "
            + tail(proc.stderr or proc.stdout)
        )
    return proc


def extract_b64(text: str, begin: str, end: str) -> bytes:
    start = text.find(begin)
    if start < 0:
        raise BlineError("guest output is missing marker " + begin)
    start += len(begin)
    stop = text.find(end, start)
    if stop < 0:
        raise BlineError("guest output is missing marker " + end)
    payload = "".join(text[start:stop].split())
    try:
        return base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise BlineError("invalid base64 payload from guest: " + str(exc)) from exc


def guest_preflight(ctx: dict) -> dict:
    if ctx["skip_guest"]:
        return {"required": False}
    script = chr(10).join(
        [
            "set -euo pipefail",
            "uname -s",
            "uname -m",
            "uname -r",
            "python3 -c 'import sys; print(sys.version.split()[0])'",
            "command -v valgrind >/dev/null 2>&1 && valgrind --version || echo NO_VALGRIND",
        ]
    )
    proc = guest_sh(ctx, script, timeout=180.0)
    lines = [line for line in (proc.stdout or "").strip().splitlines() if line.strip()]
    if len(lines) < 5:
        raise BlineError("guest preflight failed; got: " + tail(proc.stdout))
    return {
        "uname_s": lines[0].strip(),
        "machine": lines[1].strip(),
        "kernel": lines[2].strip(),
        "python": lines[3].strip(),
        "valgrind": lines[4].strip(),
        "vm": ctx["vm"],
        "limactl": ctx["limactl"],
    }


# ---------------------------------------------------------------------------
# Case loading and hash binding
# ---------------------------------------------------------------------------
def _find_site_evidence(case_dir: Path) -> dict | None:
    """Read optional static defect-site evidence authored by the corpus owner.

    The B-line corpus writes `site/target/roles.json` with a `defect_site`
    object (kind/address/function/roles).  The address is an instruction
    address; it is only usable as an `auto_repair --site` argument when the
    defect site is a direct CALL, so the kind is preserved and checked later.
    """
    for name in ("site/target/roles.json", "site.json", "defect-site.json", "site-info.json"):
        path = case_dir / name
        if not path.is_file():
            continue
        document = load_json(path)
        if not isinstance(document, dict):
            continue
        defect = document.get("defect_site")
        if not isinstance(defect, dict) and isinstance(document.get("localisation"), dict):
            localisation = document["localisation"]
            defect = {
                "kind": "manual",
                "address": localisation.get("symbol_address"),
                "function": localisation.get("function"),
            }
        if not isinstance(defect, dict):
            defect = document
        site = defect.get("address") or defect.get("site") or defect.get("call_site")
        target = (
            defect.get("target")
            or defect.get("target_symbol")
            or defect.get("callee")
            or document.get("target")
        )
        roles = defect.get("roles") or document.get("roles")
        return {
            "path": rel(path),
            "sha256": sha256_file(path),
            "kind": defect.get("kind") if isinstance(defect.get("kind"), str) else None,
            "site": site if isinstance(site, str) else None,
            "target": target if isinstance(target, str) else None,
            "function": defect.get("function") if isinstance(defect.get("function"), str) else None,
            "roles": roles if isinstance(roles, dict) else None,
            "document": document,
        }
    return None


def _contract_capacity(contract: dict | None) -> int | None:
    """Return the frozen capacity from ContractV2 stated_criteria, if declared."""
    if not isinstance(contract, dict):
        return None
    criteria = contract.get("stated_criteria")
    if not isinstance(criteria, dict):
        return None
    parameters = criteria.get("parameters")
    if not isinstance(parameters, dict):
        return None
    for key in ("capacity_bytes", "capacity_elements", "capacity"):
        value = parameters.get(key)
        if isinstance(value, int) and not isinstance(value, bool) and value > 0:
            return value
    return None


def load_case(case_dir: Path, corpus: str, case_id: str | None) -> dict:
    if not case_dir.is_dir():
        raise CorpusCaseError("case directory not found: " + str(case_dir))
    missing = [name for name in REQUIRED_CASE_FILES if not (case_dir / name).is_file()]
    if missing:
        raise CorpusCaseError("missing required file(s): " + ", ".join(missing))
    cases_path = case_dir / "cases" / "cases.json"
    cases_doc = load_json(cases_path)
    if not isinstance(cases_doc, dict) or not isinstance(cases_doc.get("cases"), list):
        raise CorpusCaseError("cases/cases.json is not a CaseSetV1 document")
    fixture_ids = set()
    if isinstance(cases_doc.get("fixture_id"), str):
        fixture_ids.add(cases_doc["fixture_id"])
    contract = None
    contract_path = case_dir / "contract.json"
    if contract_path.is_file():
        contract = load_json(contract_path)
        if not isinstance(contract, dict):
            raise CorpusCaseError("contract.json is not a JSON object")
        if isinstance(contract.get("fixture_id"), str):
            fixture_ids.add(contract["fixture_id"])
    fixture_manifest = None
    manifest_path = case_dir / "fixture-manifest.json"
    if manifest_path.is_file():
        fixture_manifest = load_json(manifest_path)
        if not isinstance(fixture_manifest, dict):
            raise CorpusCaseError("fixture-manifest.json is not a JSON object")
        if isinstance(fixture_manifest.get("fixture_id"), str):
            fixture_ids.add(fixture_manifest["fixture_id"])
    if len(fixture_ids) > 1:
        raise CorpusCaseError(
            "inconsistent fixture_id across case documents: " + repr(sorted(fixture_ids))
        )
    effective_id = case_id or (sorted(fixture_ids)[0] if fixture_ids else case_dir.name)
    document_name = cases_doc.get("document")
    cases_format = (
        "cve-cases-v1"
        if isinstance(document_name, str) and "cve-cases" in document_name
        else "cases-v1"
    )
    execution_contract = (
        cases_doc.get("execution") if isinstance(cases_doc.get("execution"), dict) else None
    )

    # defect class / cwe: contract or fixture manifest (the corpus owner said so)
    defect_class = None
    cwe = None
    for source in (contract, fixture_manifest):
        if isinstance(source, dict):
            defect_class = defect_class or source.get("defect_class")
            cwe = cwe or source.get("cwe")
    input_sha256 = {"cases/cases.json": sha256_file(cases_path)}
    for name in ("vuln.elf", "contract.json", "fixture-manifest.json"):
        path = case_dir / name
        if path.is_file():
            input_sha256[name] = sha256_file(path)
    binary_sha = input_sha256["vuln.elf"]

    corpus_record = None
    corpus_manifest_path = case_dir.parent / "manifest.json"
    if corpus_manifest_path.is_file():
        try:
            corpus_document = load_json(corpus_manifest_path)
        except CorpusCaseError:
            corpus_document = None
        if isinstance(corpus_document, dict):
            for record in corpus_document.get("records", []):
                if isinstance(record, dict) and record.get("case_id") == effective_id:
                    corpus_record = record
                    break

    if isinstance(cases_doc.get("target"), dict):
        target = cases_doc["target"]
        if isinstance(target.get("binary_sha256"), str):
            cve_checks = {"cases.target.binary_sha256": target["binary_sha256"] == binary_sha}
            if isinstance(target.get("binary_size"), int):
                cve_checks["cases.target.binary_size"] = (
                    target["binary_size"] == (case_dir / "vuln.elf").stat().st_size
                )
            if any(value is False for value in cve_checks.values()):
                raise CorpusCaseError(
                    "cases.json target does not bind to vuln.elf: "
                    + json.dumps(cve_checks, sort_keys=True)
                )
    hash_binding = "case-files"
    binding_checks = {}
    sibling_sums = case_dir.parent / "SHA256SUMS"
    if sibling_sums.is_file():
        checked = 0
        for line in sibling_sums.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) != 2:
                continue
            declared, relpath = parts[0], parts[1].strip()
            if not relpath.startswith(case_dir.name + "/"):
                continue
            path = case_dir.parent / relpath
            if not path.is_file():
                binding_checks["SHA256SUMS:" + relpath] = False
                continue
            binding_checks["SHA256SUMS:" + relpath] = sha256_file(path) == declared
            checked += 1
        if checked and any(value is False for value in binding_checks.values()):
            raise CorpusCaseError(
                "case file does not match the corpus SHA256SUMS: "
                + json.dumps(
                    {key: value for key, value in binding_checks.items() if value is False},
                    sort_keys=True,
                )
            )
    if corpus_record is not None:
        for filename, record_key in (
            ("vuln.elf", "vuln_elf_sha256"),
            ("contract.json", "contract_sha256"),
            ("cases/cases.json", "cases_sha256"),
            ("fixture-manifest.json", "fixture_manifest_sha256"),
        ):
            declared = corpus_record.get(record_key)
            if isinstance(declared, str):
                binding_checks["corpus_manifest." + record_key] = (
                    input_sha256.get(filename) == declared
                )
    declared = None
    if isinstance(contract, dict) and isinstance(contract.get("binary_sha256"), str):
        declared = contract["binary_sha256"]
    if declared is not None:
        binding_checks["contract.binary_sha256"] = declared == binary_sha
    declared_manifest = None
    if isinstance(fixture_manifest, dict) and isinstance(fixture_manifest.get("binary"), dict):
        declared_manifest = fixture_manifest["binary"].get("sha256")
        size = fixture_manifest["binary"].get("size")
        if isinstance(size, int):
            binding_checks["fixture_manifest.binary.size"] = (
                size == (case_dir / "vuln.elf").stat().st_size
            )
    if declared_manifest is not None:
        binding_checks["fixture_manifest.binary.sha256"] = declared_manifest == binary_sha
    if any(value is False for value in binding_checks.values()):
        raise CorpusCaseError(
            "declared binary hash/size does not bind to vuln.elf: "
            + json.dumps(binding_checks, sort_keys=True)
        )
    if binding_checks:
        hash_binding = "case-files+declared"

    cases = cases_doc["cases"]
    trigger = None
    trigger_source = None
    trigger_path = case_dir / "trigger.json"
    if trigger_path.is_file():
        trigger_doc = load_json(trigger_path)
        if not isinstance(trigger_doc, dict):
            raise CorpusCaseError("trigger.json is not a JSON object")
        trigger = {
            "argv": list(trigger_doc.get("argv") or []),
            "stdin": trigger_doc.get("stdin") or "",
            "env": dict(trigger_doc.get("env") or {}),
        }
        trigger_source = rel(trigger_path)
    else:
        for case in cases:
            if case.get("kind") in TRIGGER_KINDS:
                trigger = {
                    "argv": list(case.get("argv") or []),
                    "stdin": case.get("stdin") or "",
                    "env": dict(case.get("env") or {}),
                }
                trigger_source = "cases.json:" + str(case.get("id"))
                break
        if trigger is None and cases:
            case = cases[0]
            trigger = {
                "argv": list(case.get("argv") or []),
                "stdin": case.get("stdin") or "",
                "env": dict(case.get("env") or {}),
            }
            trigger_source = (
                "cases.json:" + str(case.get("id")) + " (no invalid/poc case; first case)"
            )
    if trigger is None:
        raise CorpusCaseError("cases/cases.json has no usable trigger case")

    return {
        "case_id": effective_id,
        "corpus": corpus,
        "dir": rel(case_dir),
        "case_dir": case_dir,
        "fixture_id": (sorted(fixture_ids)[0] if fixture_ids else effective_id),
        "cases_format": cases_format,
        "execution_contract": execution_contract,
        "defect_class": defect_class,
        "cwe": cwe,
        "contract": contract,
        "fixture_manifest": fixture_manifest,
        "cases_doc": cases_doc,
        "cases_path": cases_path,
        "input_sha256": input_sha256,
        "hash_binding": hash_binding,
        "binding_checks": binding_checks,
        "trigger": trigger,
        "trigger_source": trigger_source,
        "parameterization": (
            (corpus_record or {}).get("parameterization")
            or (
                isinstance(fixture_manifest, dict)
                and isinstance(fixture_manifest.get("provenance"), dict)
                and fixture_manifest["provenance"].get("parameterization")
            )
        ),
        "corpus_record": corpus_record,
        "site_evidence": _find_site_evidence(case_dir),
        "case_kinds": sorted({str(case.get("kind")) for case in cases}),
        "has_valid_case": any(case.get("kind") == "valid" for case in cases),
    }


# ---------------------------------------------------------------------------
# Staging (host home is the only path the guest can read; the worktree is /tmp)
# ---------------------------------------------------------------------------
def stage_scripts(ctx: dict) -> dict:
    stage = ctx["stage_run"] / "scripts"
    ready = stage / "READY"
    if ready.is_file() and ready.read_text(encoding="utf-8").strip() == "v2":
        return {"root": stage, "sanitizer_runner": stage / "guest" / "sanitizer_runner.py"}
    if stage.exists():
        shutil.rmtree(stage)
    (stage / "guest").mkdir(parents=True)
    shutil.copy2(ROOT / "guest" / "sanitizer_runner.py", stage / "guest" / "sanitizer_runner.py")
    shutil.copy2(
        ROOT / "benchmark" / "b-line" / "tools" / "bline_guest_run.py",
        stage / "bline_guest_run.py",
    )
    cve_runner = ROOT / "benchmark" / "b-line" / "cases-cve" / "runner" / "run_cases.py"
    if cve_runner.is_file():
        (stage / "runner").mkdir(parents=True, exist_ok=True)
        shutil.copy2(cve_runner, stage / "runner" / "run_cases.py")
    # The guest-side sanitizer_runner imports pipeline.verify.sanitizer; the
    # repo uses namespace packages (no __init__.py), so stage the pipeline tree
    # as-is instead of individual files.
    shutil.copytree(
        ROOT / "pipeline",
        stage / "pipeline",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    (stage / "READY").write_text("v2" + chr(10), encoding="utf-8")
    return {"root": stage, "sanitizer_runner": stage / "guest" / "sanitizer_runner.py"}


def stage_case_fixture(ctx: dict, case: dict) -> Path:
    target = ctx["stage_run"] / "cases" / _safe_id(case["case_id"]) / "fixture"
    if target.exists():
        shutil.rmtree(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(case["case_dir"], target)
    return target


def _safe_id(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._-")
    return cleaned or ("case-" + sha256_bytes(value.encode())[:12])


def _env_prefix(env: dict) -> str:
    if not env:
        return ""
    parts = []
    for key in sorted(env):
        parts.append(shlex.quote(str(key)) + "=" + shlex.quote(str(env[key])))
    return "env " + " ".join(parts) + " "


# ---------------------------------------------------------------------------
# Sanitizer stage
# ---------------------------------------------------------------------------
def _native_source_files(case: dict) -> tuple[list[Path], list[Path]]:
    """Return (sources, support_files) for the native-rebuild sanitizer mode."""
    case_dir: Path = case["case_dir"]
    sources: list[Path] = []
    if (case_dir / "source").is_dir():
        for path in sorted((case_dir / "source").rglob("*.c")):
            sources.append(path)
    if not sources and isinstance(case.get("fixture_manifest"), dict):
        provenance = case["fixture_manifest"].get("provenance") or {}
        source_rel = provenance.get("juliet_source_rel")
        if isinstance(source_rel, str):
            path = ROOT / "benchmark" / "b-line" / "juliet" / "sources" / source_rel
            if path.is_file():
                sources.append(path)
    if not sources and isinstance(case.get("fixture_manifest"), dict):
        provenance = case["fixture_manifest"].get("provenance") or {}
        candidates = []
        for key in ("source", "sources", "juliet_source", "testcase"):
            value = provenance.get(key)
            if isinstance(value, dict) and isinstance(value.get("path"), str):
                candidates.append(value["path"])
            if isinstance(value, list):
                for item in value:
                    if isinstance(item, dict) and isinstance(item.get("path"), str):
                        candidates.append(item["path"])
                    if isinstance(item, str):
                        candidates.append(item)
            if isinstance(value, str):
                candidates.append(value)
        for candidate in candidates:
            path = ROOT / candidate
            if not path.is_file():
                path = ROOT / "benchmark" / "b-line" / candidate
            if path.is_file() and path.suffix == ".c":
                sources.append(path)
    support_dir = ROOT / "benchmark" / "b-line" / "juliet" / "support"
    support = (
        [path for path in sorted(support_dir.iterdir()) if path.is_file()]
        if support_dir.is_dir()
        else []
    )
    return sources, support


def run_sanitizer_stage(case: dict, ctx: dict, out_dir: Path) -> dict:
    mode = ctx["sanitizer_mode"]
    result = {
        "mode": mode,
        "status": "unsupported",
        "reason": None,
        "finding": None,
        "report_sha256": None,
        "report_excerpt": None,
        "guest_seconds": 0.0,
        "provenance": None,
        "errors": [],
    }
    sanitizer_dir = out_dir / "sanitizer"
    sanitizer_dir.mkdir(parents=True, exist_ok=True)
    if mode == "off":
        result["reason"] = "sanitizer stage disabled by --sanitizer-mode off"
        return result
    if mode == "native-rebuild" and case.get("cases_format") == "cve-cases-v1":
        result["reason"] = (
            "no vendored C source for a native-aarch64 rebuild (the real-CVE target "
            "source is fetched by build.sh at build time and is not vendored), and a "
            "real x86_64 valgrind cannot run on this aarch64 guest (measured: "
            "qemu-x86_64 + valgrind-amd64 aborts with an internal MAPERR SIGSEGV); "
            "sanitizer evidence for this real-CVE target is deferred to a cloud "
            "x86_64 runner"
        )
        return result
    if mode == "record":
        candidates = []
        if ctx.get("report_file"):
            candidates.append(ctx["report_file"])
        cloud_dir = ROOT / "benchmark" / "b-line" / "summary" / "cloud-valgrind" / case["case_id"]
        candidates.extend(
            [
                cloud_dir / "report.txt",
                cloud_dir / "valgrind.json",
                case["case_dir"] / "sanitizer" / "report.txt",
            ]
        )
        report_path = next((path for path in candidates if path.is_file()), candidates[-1])
        if not report_path.is_file():
            result["reason"] = "no recorded sanitizer report; looked for: " + ", ".join(
                str(path) for path in candidates
            )
            return result
        report = report_path.read_text(encoding="utf-8", errors="replace")
        finding = classify_report(report)
        result["finding"] = finding
        result["report_sha256"] = sha256_bytes(report.encode("utf-8"))
        result["report_excerpt"] = report[:4000]
        result["status"] = "routed" if finding.get("status") == "routed" else "unsupported"
        result["reason"] = None if result["status"] == "routed" else str(finding.get("reason"))
        (sanitizer_dir / "report.txt").write_text(report, encoding="utf-8")
        return result
    if ctx["skip_guest"]:
        result["reason"] = "guest skipped (-skip-guest): no sanitizer evidence"
        return result

    scripts = stage_scripts(ctx)
    fixture = stage_case_fixture(ctx, case)
    sid = _safe_id(case["case_id"])
    env_prefix = _env_prefix(case["trigger"].get("env") or {})
    args: list[str] = []
    trigger_argv = case["trigger"].get("argv") or []
    for item in trigger_argv:
        args.append("--arg " + shlex.quote(str(item)))
    stdin_text = case["trigger"].get("stdin") or ""
    guest_dir = "/tmp/bp-bline-sanitizer/" + sid

    if mode == "guest":
        script = chr(10).join(
            [
                "set -x",
                "set -uo pipefail",
                "D=" + shlex.quote(guest_dir),
                "rm -rf " + shlex.quote(guest_dir),
                "mkdir -p " + shlex.quote(guest_dir),
                "cp -R " + shlex.quote(str(fixture)) + "/. " + shlex.quote(guest_dir) + "/",
                "chmod +x " + shlex.quote(guest_dir) + "/vuln.elf",
                env_prefix
                + "python3 "
                + shlex.quote(str(scripts["sanitizer_runner"]))
                + " --elf "
                + shlex.quote(guest_dir)
                + "/vuln.elf "
                + " ".join(args)
                + " --stdin "
                + shlex.quote(stdin_text)
                + " --timeout "
                + str(int(ctx["timeout"]))
                + " --out "
                + shlex.quote(guest_dir)
                + "/valgrind.json >/dev/null 2>"
                + shlex.quote(guest_dir)
                + "/vg.err || true",
                "echo " + MARK_SANITIZER,
                "base64 -w0 " + shlex.quote(guest_dir) + "/valgrind.json 2>/dev/null || true",
                "echo",
                "echo " + MARK_SANITIZER,
                "echo " + MARK_SANITIZER + "_ERR",
                "base64 -w0 " + shlex.quote(guest_dir) + "/vg.err 2>/dev/null || true",
                "echo",
                "echo " + MARK_SANITIZER + "_ERR",
            ]
        )
        started = time.monotonic()
        proc = guest_sh(ctx, script)
        result["guest_seconds"] = round(time.monotonic() - started, 3)
        raw = extract_b64(proc.stdout, MARK_SANITIZER, MARK_SANITIZER)
        stderr_payload = extract_b64(proc.stdout, MARK_SANITIZER + "_ERR", MARK_SANITIZER + "_ERR")
        document = json.loads(raw.decode("utf-8"))
        result["finding"] = document.get("finding")
        result["report_sha256"] = (document.get("finding") or {}).get("report_sha256")
        result["report_excerpt"] = document.get("report_excerpt")
        finding = document.get("finding") or {}
        result["status"] = "routed" if finding.get("status") == "routed" else "unsupported"
        result["reason"] = None if result["status"] == "routed" else str(finding.get("reason"))
        result["provenance"] = (
            "real valgrind on the x86_64 target ELF inside the guest (guest/sanitizer_runner.py)"
        )
        if result["report_excerpt"]:
            (sanitizer_dir / "report.txt").write_text(result["report_excerpt"], encoding="utf-8")
        if stderr_payload:
            (sanitizer_dir / "guest_stderr.txt").write_text(
                stderr_payload.decode("utf-8", errors="replace"), encoding="utf-8"
            )
        write_json(sanitizer_dir / "valgrind.json", document)
        return result

    if mode != "native-rebuild":
        raise BlineError("unknown sanitizer mode: " + str(mode))

    sources, support = _native_source_files(case)
    if not sources:
        result["reason"] = (
            "native-rebuild sanitizer mode needs the case C source; none found under "
            "case/source/ or fixture-manifest provenance"
        )
        return result
    native_root = ctx["stage_run"] / "cases" / sid / "native"
    if native_root.exists():
        shutil.rmtree(native_root)
    (native_root / "src").mkdir(parents=True)
    (native_root / "support").mkdir(parents=True)
    for source in sources:
        shutil.copy2(source, native_root / "src" / source.name)
    for item in support:
        shutil.copy2(item, native_root / "support" / item.name)
    guest_native = "/tmp/bp-bline-native/" + sid
    compile_command = (
        "gcc -O0 -g -fno-pie -no-pie -fno-stack-protector -DINCLUDEMAIN -I support "
        + "src/*.c support/io.c -o native.elf -lpthread"
    )
    script = chr(10).join(
        [
            "set -x",
            "set -uo pipefail",
            "D=" + shlex.quote(guest_native),
            "rm -rf " + shlex.quote(guest_native),
            "mkdir -p "
            + shlex.quote(guest_native)
            + "/src "
            + shlex.quote(guest_native)
            + "/support",
            "cp -R "
            + shlex.quote(str(native_root / "src"))
            + "/. "
            + shlex.quote(guest_native)
            + "/src/",
            "cp -R "
            + shlex.quote(str(native_root / "support"))
            + "/. "
            + shlex.quote(guest_native)
            + "/support/",
            "cd " + shlex.quote(guest_native),
            ("(" + compile_command + " >compile.out 2>compile.err; echo $? > compile.status)"),
            "sha256sum native.elf > native.sha256 2>/dev/null || true",
            'if [ "$(cat compile.status)" = "0" ]; then',
            "  "
            + env_prefix
            + "python3 "
            + shlex.quote(str(scripts["sanitizer_runner"]))
            + " --elf "
            + shlex.quote(guest_native)
            + "/native.elf "
            + " ".join(args)
            + " --stdin "
            + shlex.quote(stdin_text)
            + " --timeout "
            + str(int(ctx["timeout"]))
            + " --out "
            + shlex.quote(guest_native)
            + "/valgrind.json >/dev/null 2>vg.err || true",
            "fi",
            "python3 - <<'PYEOF'",
            "import base64, json, pathlib",
            "d = pathlib.Path(" + repr(guest_native) + ")",
            "def r(name):",
            "    p = d / name",
            "    try:",
            "        return p.read_bytes()",
            "    except OSError:",
            "        return None",
            "def dec(name, tail=0):",
            "    data = r(name) or b''",
            "    data = data[-tail:] if tail else data",
            "    return data.decode('utf-8', 'replace')",
            "vg = r('valgrind.json')",
            "payload = {",
            "    'compile_status': dec('compile.status').strip(),",
            "    'compile_stderr_tail': dec('compile.err', 2000),",
            "    'native_sha256': dec('native.sha256').split()[:1],",
            "    'valgrind_json_b64': base64.b64encode(vg).decode() if vg else None,",
            "    'valgrind_stderr_tail': dec('vg.err', 1000),",
            "}",
            "print(base64.b64encode(json.dumps(payload).encode()).decode())",
            "PYEOF",
        ]
    )
    started = time.monotonic()
    proc = guest_sh(ctx, script)
    result["guest_seconds"] = round(time.monotonic() - started, 3)
    payload = json.loads(
        base64.b64decode(
            next(
                line for line in reversed((proc.stdout or "").strip().splitlines()) if line.strip()
            )
        ).decode("utf-8")
    )
    result["provenance"] = (
        "sanitizer evidence from native-aarch64 rebuild of the same C source and trigger "
        "inside the guest (real native valgrind 3.22.0); the repair target remains the "
        "x86_64 ELF"
    )
    result["native_elf_sha256"] = (payload.get("native_sha256") or [None])[0]
    result["compile_status"] = payload.get("compile_status")
    result["compile_stderr_tail"] = payload.get("compile_stderr_tail")
    if payload.get("compile_status") != "0":
        result["status"] = "error"
        result["reason"] = (
            "native rebuild failed (gcc exit " + str(payload.get("compile_status")) + ")"
        )
        result["errors"].append(
            result["reason"] + ": " + tail(payload.get("compile_stderr_tail") or "")
        )
        (sanitizer_dir / "compile_stderr.txt").write_text(
            payload.get("compile_stderr_tail") or "", encoding="utf-8"
        )
        return result
    if not payload.get("valgrind_json_b64"):
        stage_error = tail(payload.get("valgrind_stderr_tail") or "")
        (sanitizer_dir / "guest_stderr.txt").write_text(
            payload.get("valgrind_stderr_tail") or "", encoding="utf-8"
        )
        result["status"] = "error"
        result["reason"] = "native valgrind produced no structured result"
        result["errors"].append(result["reason"] + (": " + stage_error if stage_error else ""))
        return result
    document = json.loads(base64.b64decode(payload["valgrind_json_b64"]).decode("utf-8"))
    write_json(sanitizer_dir / "valgrind.json", document)
    result["finding"] = document.get("finding")
    finding = document.get("finding") or {}
    result["status"] = "routed" if finding.get("status") == "routed" else "unsupported"
    result["reason"] = None if result["status"] == "routed" else str(finding.get("reason"))
    result["report_excerpt"] = document.get("report_excerpt")
    result["report_sha256"] = sha256_bytes((document.get("report_excerpt") or "").encode("utf-8"))
    if document.get("report_excerpt"):
        (sanitizer_dir / "report.txt").write_text(document["report_excerpt"], encoding="utf-8")
    return result


# ---------------------------------------------------------------------------
# Repair stage
# ---------------------------------------------------------------------------
def default_key_file() -> Path | None:
    """Return the first existing BRKEY0 key file, if any (never printed)."""
    for path in DEFAULT_KEY_FILES:
        if path.is_file():
            return path
    return None


def provider_preflight() -> dict:
    """Report provider reachability honestly; no per-case provider call is made."""
    env_key = (os.environ.get("DEEPSEEK_API_KEY") or "").strip()
    key_source = None
    if env_key:
        key_source = "env:DEEPSEEK_API_KEY"
    else:
        for path in DEFAULT_KEY_FILES:
            if path.is_file():
                key_source = rel(path) if str(path).startswith(str(ROOT)) else str(path)
                break
    return {
        "key_available": bool(env_key or key_source),
        "key_source": key_source,
        "model_env": os.environ.get("DEEPSEEK_MODEL"),
        "live_plan_application": "not_wired",
        "reason": (
            "scripts/auto_repair.py is the deterministic template path (it records a "
            "prompt sha256 but makes no provider call); the only wired live-plan path "
            "(scripts/run_auto.py --planner live) needs a fixture CrashContextV1 and is "
            "not applicable to an arbitrary real-ELF corpus case; per-case llm_tokens "
            "therefore stays null (never estimated)"
        ),
    }


LIVE_SHAPE_REFUSAL_MARKERS = (
    "cannot derive roles",
    "no defect site",
    "is not a direct CALL",
    "no defect_class/cwe",
    "defect site kind",
    "unsupported_site_kind",
)


def classify_live_run(live_run: dict) -> dict:
    """Map one tools/run_live_repair.py result to a protocol outcome.

    Kept as a pure function so recorded rows can be reclassified without
    re-calling the provider (no token is ever invented or re-spent).
    """
    status = str(live_run.get("status") or "")
    report = live_run.get("report") or {}
    report_status = str(report.get("status") or "")
    reason = str(live_run.get("reason") or report.get("error") or "")
    if status == "patched":
        return {"outcome": "verified_or_rejected_by_verdict", "stage": "live_verified"}
    if status == "unsupported" or any(marker in reason for marker in LIVE_SHAPE_REFUSAL_MARKERS):
        return {
            "outcome": "unsupported",
            "stage": "live_plan",
            "unsupported_reason": "live plan refused (shape/capability): " + reason,
        }
    if status in ("plan_rejected", "apply_failed") or report_status in (
        "rejected_mechanism_mismatch",
        "rejected_primitive_mismatch",
        "rejected_plan_invalid",
        "rejected_plan_language",
        "rejected_site_mismatch",
        "apply_failed",
    ):
        # Candidate construction failed before a VerdictV1 existed: metrics.md
        # v1 maps that to the rejected bucket with a stage diagnostic.
        return {
            "outcome": "rejected",
            "stage": "live_plan",
            "rejected_reason": "compile",
        }
    return {
        "outcome": "error",
        "stage": "live_plan",
        "unmeasured_reason": "live: " + (reason or status or "unknown live failure"),
    }


def run_live_repair_stage(case: dict, ctx: dict, sanitizer: dict, out_dir: Path) -> dict:
    """Invoke the single wired live entry point: tools/run_live_repair.py.

    The tool performs the real provider call (model / prompt sha256 / tokens are
    recorded by it in cost.json) and writes candidate.elf only when a validated
    FixPlanV3 was applied.  This driver never invents tokens: they are copied
    from the tool's cost.json, and a failed/invalid plan is recorded verbatim.
    """
    tool = ROOT / "benchmark" / "b-line" / "tools" / "run_live_repair.py"
    live_out = out_dir / "repair" / "live"
    live: dict = {
        "tool": rel(tool),
        "tool_sha256": sha256_file(tool) if tool.is_file() else None,
        "dry_run": bool(ctx.get("live_dry_run")),
        "model_requested": ctx.get("live_model"),
        "status": None,
        "reason": None,
        "candidate": None,
        "candidate_sha256": None,
        "report": None,
        "cost": None,
        "exit_code": None,
    }
    result = {
        "planner": "live",
        "auto": {"status": "not_run", "reason": None, "candidate": None},
        "live": provider_preflight(),
        "live_run": live,
        "errors": [],
    }
    repair_dir = out_dir / "repair"
    repair_dir.mkdir(parents=True, exist_ok=True)
    if not tool.is_file():
        live["status"] = "tool_missing"
        live["reason"] = "live entry point benchmark/b-line/tools/run_live_repair.py is missing"
        result["auto"]["status"] = "error"
        result["auto"]["reason"] = live["reason"]
        return result
    command = [
        ctx["python"],
        str(tool),
        "--case",
        str(case["case_dir"]),
        "--out",
        str(live_out),
        "--model",
        str(ctx.get("live_model") or "deepseek-flash"),
    ]
    # Lead rule (task-27): the provider key is decoded in memory and injected as
    # DEEPSEEK_API_KEY for the subprocess; never pass or write a key file when
    # the environment already carries the key.
    env_key = (os.environ.get("DEEPSEEK_API_KEY") or "").strip()
    key_file = None if env_key else (ctx.get("live_key_file") or default_key_file())
    if key_file:
        command.extend(["--key-file", str(key_file)])
    if ctx.get("live_dry_run"):
        command.append("--dry-run")
    # Only target-architecture reports may steer the live plan: the
    # native-rebuild report comes from an aarch64 rebuild and its router class
    # can differ from the x86-64 target's declared class (measured on the
    # format-string cases); for live planning the frozen fixture-manifest
    # defect_class is the authority instead.
    valgrind_path = out_dir / "sanitizer" / "valgrind.json"
    if (
        valgrind_path.is_file()
        and sanitizer.get("status") == "routed"
        and ctx["sanitizer_mode"] != "native-rebuild"
    ):
        command.extend(["--valgrind-report", str(valgrind_path)])
    site_evidence = case.get("site_evidence") or {}
    if site_evidence.get("site") and site_evidence.get("kind") == "call":
        command.extend(["--site", str(site_evidence["site"])])
    if site_evidence.get("target"):
        command.extend(["--target-symbol", str(site_evidence["target"])])
    capacity = _contract_capacity(case.get("contract"))
    if capacity is not None:
        command.extend(["--capacity", str(capacity)])
    started = time.monotonic()
    proc = run_host(command, timeout=ctx["host_timeout"])
    live["wall_seconds"] = round(time.monotonic() - started, 3)
    live["exit_code"] = proc.returncode
    live_out.mkdir(parents=True, exist_ok=True)
    (live_out / "stdout.txt").write_text(proc.stdout or "", encoding="utf-8")
    (live_out / "stderr.txt").write_text(proc.stderr or "", encoding="utf-8")
    report_path = live_out / "repair-report.json"
    cost_path = live_out / "cost.json"
    if report_path.is_file():
        live["report"] = {
            key: json.loads(report_path.read_text(encoding="utf-8")).get(key)
            for key in (
                "status",
                "error",
                "site",
                "site_kind",
                "target_symbol",
                "mechanism",
                "expected_action",
                "action",
                "declared_primitives",
                "prompt_builder",
                "prompt_sha256",
                "model",
                "defect_class",
                "cwe",
                "roles",
            )
        }
    if cost_path.is_file():
        document = json.loads(cost_path.read_text(encoding="utf-8"))
        live["cost"] = {
            key: document.get(key)
            for key in (
                "model_id",
                "model_requested",
                "prompt_sha256",
                "response_sha256",
                "tokens",
                "rounds",
                "retries",
                "attempts",
                "prompt_sha256_final",
                "guest_seconds",
            )
        }
    status = (live.get("report") or {}).get("status") or ""
    live["status"] = {
        "candidate_written": "patched",
        "dry_run": "dry_run",
        "provider_error": "provider_error",
        "unsupported_site_kind": "unsupported",
        "unsupported_mechanism": "unsupported",
        "unsupported_primitive": "unsupported",
        "rejected_plan_invalid": "plan_rejected",
        "rejected_mechanism_mismatch": "plan_rejected",
        "rejected_primitive_mismatch": "plan_rejected",
        "rejected_plan_language": "plan_rejected",
        "rejected_site_mismatch": "plan_rejected",
        "apply_failed": "apply_failed",
    }.get(str(status), "error")
    if live["status"] == "error":
        refusal = str((live.get("report") or {}).get("error") or "") + " " + str(proc.stderr or "")
        shape_refusal = any(
            marker in refusal
            for marker in (
                "no defect site",
                "is not a direct CALL",
                "unsupported_site_kind",
                "defect site kind",
            )
        )
        if shape_refusal:
            live["status"] = "unsupported"
            live["reason"] = "site shape not patchable by the live tool: " + tail(refusal)
            result["auto"]["status"] = "unsupported"
            result["auto"]["reason"] = live["reason"]
            return result
        live["reason"] = (
            "run_live_repair.py exited "
            + str(proc.returncode)
            + " with status "
            + repr(status)
            + ": "
            + tail(proc.stderr or proc.stdout)
        )
    else:
        live["reason"] = (live.get("report") or {}).get("error")
    if live["status"] == "patched":
        candidate = live_out / "candidate.elf"
        if not candidate.is_file():
            live["status"] = "error"
            live["reason"] = (
                "run_live_repair.py reported candidate_written but wrote no candidate.elf"
            )
            result["auto"]["status"] = "error"
            result["auto"]["reason"] = live["reason"]
            return result
        live["candidate"] = str(candidate)
        live["candidate_sha256"] = sha256_file(candidate)
        result["auto"]["status"] = "patched"
        result["auto"]["candidate"] = str(candidate)
        result["auto"]["candidate_sha256"] = live["candidate_sha256"]
        result["auto"]["prompt_sha256"] = (live.get("report") or {}).get("prompt_sha256")
        return result
    result["auto"]["status"] = {
        "unsupported": "unsupported",
        "dry_run": "dry_run",
        "provider_error": "provider_error",
        "plan_rejected": "plan_rejected",
        "apply_failed": "apply_failed",
    }.get(live["status"], "error")
    result["auto"]["reason"] = "live: " + str(live.get("reason") or live["status"])
    return result


def run_repair_stage(case: dict, ctx: dict, sanitizer: dict, out_dir: Path) -> dict:
    result = {
        "planner": ctx["planner"],
        "auto": {"status": "not_run", "reason": None, "candidate": None},
        "live": provider_preflight(),
        "errors": [],
    }
    repair_dir = out_dir / "repair"
    repair_dir.mkdir(parents=True, exist_ok=True)
    write_json(repair_dir / "provider.json", result["live"])
    if ctx["planner"] == "live":
        return run_live_repair_stage(case, ctx, sanitizer, out_dir)
    if ctx["skip_guest"] and sanitizer.get("status") != "routed":
        result["auto"]["reason"] = "sanitizer stage produced no routed report"
        return result
    if sanitizer.get("status") == "unsupported":
        result["auto"]["status"] = "blocked"
        result["auto"]["reason"] = "sanitizer report did not route: " + str(sanitizer.get("reason"))
        return result
    if sanitizer.get("status") == "error":
        result["auto"]["status"] = "blocked"
        result["auto"]["reason"] = "sanitizer stage failed: " + str(sanitizer.get("reason"))
        return result
    raw_report = sanitizer.get("report_excerpt") or ""
    if not raw_report:
        result["auto"]["status"] = "blocked"
        result["auto"]["reason"] = "sanitizer report excerpt is empty"
        return result
    sanitizer_dir = out_dir / "sanitizer"
    sanitizer_dir.mkdir(parents=True, exist_ok=True)
    (sanitizer_dir / "report.raw.txt").write_text(raw_report, encoding="utf-8")
    report_text, transform = _repair_report_text(sanitizer)
    report_path = repair_dir / "report.for-repair.txt"
    report_path.write_text(report_text, encoding="utf-8")
    result["report_transform"] = transform
    result["report_for_repair_sha256"] = sha256_bytes(report_text.encode("utf-8"))
    result["report_raw_sha256"] = sha256_bytes(raw_report.encode("utf-8"))
    command = [
        ctx["python"],
        "scripts/auto_repair.py",
        "--binary",
        str(case["case_dir"] / "vuln.elf"),
        "--report",
        str(report_path),
        "--cases",
        str(case["cases_path"]),
        "--out",
        str(repair_dir),
    ]
    site_evidence = case.get("site_evidence") or {}
    capacity = _contract_capacity(case.get("contract"))
    if capacity is not None:
        command.extend(["--capacity", str(capacity)])
    # auto_repair --site must be a direct CALL; a store-kind defect site (e.g. a
    # Juliet out-of-bounds array write) cannot be passed as the patch site.
    if site_evidence.get("site") and site_evidence.get("kind") == "call":
        command.extend(["--site", str(site_evidence["site"])])
    if site_evidence.get("target"):
        command.extend(["--target", str(site_evidence["target"])])
    proc = run_host(command, timeout=ctx["host_timeout"])
    (repair_dir / "auto_repair.stdout.txt").write_text(proc.stdout or "", encoding="utf-8")
    (repair_dir / "auto_repair.stderr.txt").write_text(proc.stderr or "", encoding="utf-8")
    auto_doc_path = repair_dir / "auto-repair.json"
    document = None
    if auto_doc_path.is_file():
        document = json.loads(auto_doc_path.read_text(encoding="utf-8"))
    if document is None:
        refused = None
        for line in reversed((proc.stdout or "").strip().splitlines()):
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(payload, dict) and payload.get("status") == "error":
                refused = str(payload.get("reason") or "")
                break
        if refused is not None:
            # AutoRepairError = the engine refused this ELF shape (capability),
            # reported as unsupported with the exact reason, never as a repair.
            result["auto"]["status"] = "unsupported"
            result["auto"]["reason"] = "auto_repair refused: " + refused
            return result
        result["auto"]["status"] = "error"
        result["auto"]["reason"] = (
            "scripts/auto_repair.py exited "
            + str(proc.returncode)
            + " without auto-repair.json: "
            + tail(proc.stderr or proc.stdout)
        )
        result["errors"].append(result["auto"]["reason"])
        return result
    result["auto"]["document_sha256"] = sha256_file(auto_doc_path)
    status = document.get("status")
    result["auto"]["site"] = document.get("site")
    result["auto"]["target"] = document.get("target")
    result["auto"]["primitive"] = document.get("primitive")
    result["auto"]["prompt_sha256"] = document.get("prompt_sha256")
    if status == "patched":
        candidate = repair_dir / "candidate.elf"
        if not candidate.is_file():
            result["auto"]["status"] = "error"
            result["auto"]["reason"] = "auto_repair reported patched but wrote no candidate.elf"
            return result
        result["auto"]["status"] = "patched"
        result["auto"]["candidate"] = str(candidate)
        result["auto"]["candidate_sha256"] = sha256_file(candidate)
        return result
    if status == "unsupported":
        result["auto"]["status"] = "unsupported"
        result["auto"]["reason"] = str(document.get("reason") or "auto_repair reported unsupported")
        return result
    result["auto"]["status"] = "error"
    result["auto"]["reason"] = "auto_repair failed: " + str(document.get("reason") or status)
    result["errors"].append(result["auto"]["reason"])
    return result


# ---------------------------------------------------------------------------
# Guest observation stage
# ---------------------------------------------------------------------------
def run_cve_observations(case: dict, ctx: dict, out_dir: Path) -> dict:
    """Run the frozen real-CVE case model with its own guest reference runner.

    The cve-cases-v1 document needs execution controls CaseSetV1 does not carry
    (argv[0], euid 0, clean env, cwd).  The corpus ships
    `cases-cve/runner/run_cases.py` for exactly that; it re-execs itself under
    `sudo -n` inside the guest and checks every frozen expected_original row.
    """
    scripts = stage_scripts(ctx)
    runner = scripts["root"] / "runner" / "run_cases.py"
    if not runner.is_file():
        return {"status": "error", "reason": "cases-cve runner/run_cases.py is missing"}
    fixture = stage_case_fixture(ctx, case)
    sid = _safe_id(case["case_id"])
    guest_dir = "/tmp/bp-bline-cve/" + sid
    script = chr(10).join(
        [
            "set -x",
            "set -uo pipefail",
            "D=" + shlex.quote(guest_dir),
            "rm -rf " + shlex.quote(guest_dir),
            "mkdir -p " + shlex.quote(guest_dir) + "/case",
            "cp -R " + shlex.quote(str(fixture)) + "/. " + shlex.quote(guest_dir) + "/case/",
            "cd " + shlex.quote(guest_dir),
            "python3 "
            + shlex.quote(str(runner))
            + " --case-dir "
            + shlex.quote(guest_dir)
            + "/case --out "
            + shlex.quote(guest_dir)
            + "/observations.json > runner.stdout 2> runner.stderr; echo $? > runner.exit",
            "echo " + MARK_OBS_ORIG,
            "base64 -w0 " + shlex.quote(guest_dir) + "/observations.json 2>/dev/null || true",
            "echo",
            "echo " + MARK_OBS_ORIG,
            "echo " + MARK_OBS_ORIG + "_ERR",
            "base64 -w0 " + shlex.quote(guest_dir) + "/runner.stderr 2>/dev/null || true",
            "echo",
            "echo " + MARK_OBS_ORIG + "_ERR",
            "echo " + MARK_OBS_ORIG + "_STDOUT",
            "base64 -w0 " + shlex.quote(guest_dir) + "/runner.stdout 2>/dev/null || true",
            "echo",
            "echo " + MARK_OBS_ORIG + "_STDOUT",
        ]
    )
    started = time.monotonic()
    proc = guest_sh(ctx, script)
    wall = round(time.monotonic() - started, 3)
    raw = extract_b64(proc.stdout, MARK_OBS_ORIG, MARK_OBS_ORIG)
    stderr_raw = extract_b64(proc.stdout, MARK_OBS_ORIG + "_ERR", MARK_OBS_ORIG + "_ERR")
    time.sleep(0)
    guest_host = out_dir / "guest"
    guest_host.mkdir(parents=True, exist_ok=True)
    (guest_host / "runner.stderr.txt").write_bytes(stderr_raw)
    if not raw.strip():
        return {
            "status": "error",
            "reason": "cases-cve runner produced no observations: "
            + tail(stderr_raw.decode("utf-8", errors="replace")),
        }
    document = json.loads(raw.decode("utf-8"))
    path = guest_host / "original-cve-observations.json"
    path.write_text(json.dumps(document, indent=2) + chr(10), encoding="utf-8")
    summary = document.get("summary") or {}
    cases = document.get("observations") or []
    cases_total = int(summary.get("cases") or len(cases))
    matched = int(summary.get("matched") or 0)
    problems = []
    for row in cases:
        if not row.get("expected_ok"):
            problems.append(
                str(row.get("id")) + ": " + "; ".join(row.get("mismatches") or ["mismatch"])
            )
    durations = sum(int(row.get("duration_ms") or 0) for row in cases)
    return {
        "status": "ok",
        "format": "cve-cases-observations-v1",
        "document": document,
        "cases": cases,
        "calibration": {
            "source": "frozen cve-cases-v1 expected_original (cases-cve reference runner)",
            "cases_total": cases_total,
            "cases_checked": len(cases),
            "matched": bool(cases_total == len(cases)) and matched == cases_total,
            "problems": problems,
        },
        "original_sha256": sha256_file(path),
        "original_duration_ms": durations,
        "candidate_duration_ms": 0,
        "guest_wall_seconds": wall,
        "guest_seconds": round(durations / 1000.0, 3),
    }


def run_observations(case: dict, ctx: dict, candidate: Path | None, out_dir: Path) -> dict:
    if case.get("cases_format") == "cve-cases-v1":
        if ctx["skip_guest"]:
            return {"status": "skipped", "reason": "-skip-guest"}
        return run_cve_observations(case, ctx, out_dir)
    if ctx["skip_guest"]:
        return {"status": "skipped", "reason": "-skip-guest", "original": None, "candidate": None}
    scripts = stage_scripts(ctx)
    fixture = stage_case_fixture(ctx, case)
    sid = _safe_id(case["case_id"])
    guest_dir = "/tmp/bp-bline-obs/" + sid
    candidate_stage = fixture.parent / "candidate.elf"
    lines = [
        "set -euo pipefail",
        "D=" + shlex.quote(guest_dir),
        "rm -rf " + shlex.quote(guest_dir),
        "mkdir -p " + shlex.quote(guest_dir) + "/fixture",
        "cp -R " + shlex.quote(str(fixture)) + "/. " + shlex.quote(guest_dir) + "/fixture/",
        "chmod +x " + shlex.quote(guest_dir) + "/fixture/vuln.elf",
        "python3 "
        + shlex.quote(str(scripts["root"] / "bline_guest_run.py"))
        + " --fixture "
        + shlex.quote(guest_dir)
        + "/fixture --out "
        + shlex.quote(guest_dir)
        + "/original.json --timeout "
        + str(ctx["timeout"]),
    ]
    has_candidate = candidate is not None
    if has_candidate:
        shutil.copy2(candidate, candidate_stage)
        lines.extend(
            [
                "cp "
                + shlex.quote(str(candidate_stage))
                + " "
                + shlex.quote(guest_dir)
                + "/candidate.elf",
                "chmod +x " + shlex.quote(guest_dir) + "/candidate.elf",
                "python3 "
                + shlex.quote(str(scripts["root"] / "bline_guest_run.py"))
                + " --fixture "
                + shlex.quote(guest_dir)
                + "/fixture --elf "
                + shlex.quote(guest_dir)
                + "/candidate.elf --out "
                + shlex.quote(guest_dir)
                + "/candidate.json --timeout "
                + str(ctx["timeout"]),
            ]
        )
    lines.extend(
        [
            "echo " + MARK_OBS_ORIG,
            "base64 -w0 " + shlex.quote(guest_dir) + "/original.json",
            "echo",
            "echo " + MARK_OBS_ORIG,
        ]
    )
    if has_candidate:
        lines.extend(
            [
                "echo " + MARK_OBS_CAND,
                "base64 -w0 " + shlex.quote(guest_dir) + "/candidate.json",
                "echo",
                "echo " + MARK_OBS_CAND,
            ]
        )
    script = chr(10).join(lines)
    started = time.monotonic()
    proc = guest_sh(ctx, script)
    wall = round(time.monotonic() - started, 3)
    original = json.loads(extract_b64(proc.stdout, MARK_OBS_ORIG, MARK_OBS_ORIG).decode("utf-8"))
    guest_dir_host = out_dir / "guest"
    guest_dir_host.mkdir(parents=True, exist_ok=True)
    original_path = guest_dir_host / "original.json"
    original_path.write_text(json.dumps(original, indent=2) + chr(10), encoding="utf-8")
    candidate_obs = None
    candidate_obs_path = None
    if has_candidate:
        candidate_obs = json.loads(
            extract_b64(proc.stdout, MARK_OBS_CAND, MARK_OBS_CAND).decode("utf-8")
        )
        candidate_obs_path = guest_dir_host / "candidate.json"
        candidate_obs_path.write_text(
            json.dumps(candidate_obs, indent=2) + chr(10), encoding="utf-8"
        )
    original_ms = sum(int(row.get("duration_ms") or 0) for row in original.get("cases", []))
    candidate_ms = (
        sum(int(row.get("duration_ms") or 0) for row in candidate_obs.get("cases", []))
        if candidate_obs
        else 0
    )
    return {
        "status": "ok",
        "original": original,
        "candidate": candidate_obs,
        "original_path": original_path,
        "candidate_path": candidate_obs_path,
        "original_sha256": sha256_file(original_path),
        "candidate_sha256": sha256_file(candidate_obs_path) if candidate_obs_path else None,
        "guest_wall_seconds": wall,
        "original_duration_ms": original_ms,
        "candidate_duration_ms": candidate_ms,
        "guest_seconds": round((original_ms + candidate_ms) / 1000.0, 3),
    }


# ---------------------------------------------------------------------------
# Verdict stage
# ---------------------------------------------------------------------------
def _classify_rejected(oracle: dict) -> str:
    """Classify a case-oracle rejection (dynamic criterion failure -> cases)."""
    failed_checks = set()
    for row in oracle.get("cases", []):
        if row.get("status") != "fail":
            continue
        for check in row.get("checks", []):
            if not check.get("passed"):
                failed_checks.add(str(check.get("id")))
    if failed_checks <= {"candidate_matches_expected_candidate"}:
        return "cases"
    return "criteria:" + ",".join(sorted(failed_checks))


def run_verdict_stage(
    case: dict, ctx: dict, observations: dict, candidate: Path | None, out_dir: Path
) -> dict:
    verdict_path = out_dir / "verdict.json"
    result = {
        "verdict": None,
        "verdict_kind": None,
        "criteria_source": None,
        "verdict_sha256": None,
        "verdict_path": None,
        "criteria": None,
        "failed_cases": None,
        "reason": None,
    }
    if case.get("cases_format") == "cve-cases-v1":
        result["reason"] = (
            "cve-cases-v1 carries expected_original ground truth only and no approved "
            "candidate expectation; no candidate was produced for this real-CVE target, "
            "so no verdict exists (recorded, never invented)"
        )
        return result
    if (
        candidate is None
        or observations.get("status") != "ok"
        or observations.get("candidate") is None
    ):
        result["reason"] = "no candidate or no candidate observations; no verdict"
        return result
    try:
        oracle = verify_cases_only(
            case["cases_doc"], observations["original"], observations["candidate"]
        )
    except CaseOracleError as exc:
        result["reason"] = "case oracle refused the documents: " + str(exc)
        return result
    oracle["produced_at"] = ctx["now"]
    oracle["produced_by"] = "benchmark/b-line/tools/run_bline_case.py (case_oracle)"
    oracle["input_sha256"] = case["input_sha256"]
    oracle["candidate_sha256"] = sha256_file(candidate)
    oracle["observation_sha256"] = {
        "original": observations["original_sha256"],
        "candidate": observations["candidate_sha256"],
    }
    write_json(verdict_path, oracle)
    result["verdict"] = oracle.get("verdict")
    result["verdict_kind"] = "case_oracle"
    result["criteria_source"] = oracle.get("criteria_source")
    result["verdict_sha256"] = oracle.get("result_sha256")
    result["verdict_path"] = str(verdict_path)
    result["failed_cases"] = [
        row["id"] for row in oracle.get("cases", []) if row.get("status") != "pass"
    ]
    result["problems"] = oracle.get("problems")
    return result


# ---------------------------------------------------------------------------
# Independent original calibration + repair-report preparation
# ---------------------------------------------------------------------------
ADDR_RE = re.compile(r"0x[0-9a-fA-F]+")


def _expected_problems(expected: dict, observed: dict) -> list[str]:
    """Compare one observation against the declared expectation fields only."""
    problems: list[str] = []
    if not isinstance(expected, dict):
        return ["expectation is not an object"]
    if expected.get("crash_or_undefined"):
        return problems
    if "exit_code" in expected and observed.get("exit_code") != expected["exit_code"]:
        problems.append(
            "exit_code " + str(observed.get("exit_code")) + " != " + str(expected["exit_code"])
        )
    if "signal" in expected and observed.get("signal") != expected["signal"]:
        problems.append("signal " + str(observed.get("signal")) + " != " + str(expected["signal"]))
    for key in ("stdout", "stderr"):
        if key not in expected:
            continue
        want = expected[key].encode("utf-8") if isinstance(expected[key], str) else None
        try:
            got = base64.b64decode(str(observed.get(key + "_b64", "")), validate=True)
        except (binascii.Error, ValueError):
            problems.append(key + "_b64 is not valid base64")
            continue
        if want is None or got != want:
            problems.append(key + " differs")
    if "timed_out" in expected and observed.get("timed_out") is not expected["timed_out"]:
        problems.append("timed_out differs")
    return problems


def check_original_calibration(cases_doc: dict, original: dict) -> dict:
    """Independently re-measure the frozen expected_original from raw observations."""
    observed = {row.get("id"): row for row in original.get("cases", [])}
    problems: list[str] = []
    checked = 0
    for case in cases_doc.get("cases", []):
        case_id = case.get("id")
        row = observed.get(case_id)
        if row is None:
            problems.append(str(case_id) + ": missing observation")
            continue
        checked += 1
        expected = case.get("expected_original")
        if not isinstance(expected, dict) or expected.get("crash_or_undefined"):
            continue
        case_problems = _expected_problems(expected, row)
        if case_problems:
            problems.append(str(case_id) + ": " + "; ".join(case_problems))
    return {
        "source": "frozen CaseSetV1 expected_original",
        "cases_total": len(cases_doc.get("cases", [])),
        "cases_checked": checked,
        "matched": not problems,
        "problems": problems,
    }


def _repair_report_text(sanitizer: dict) -> tuple[str, str]:
    """Return (report text, transform note) for the deterministic repair path.

    In native-rebuild mode the report comes from an aarch64 rebuild while the
    repair target is the x86_64 ELF.  The error-kind text is architecture
    independent, but the hex addresses are not: leaving them in would let
    auto_repair pick a call site by coincidental address proximity.  The
    addresses are therefore redacted for the repair stage only; the raw report
    is kept and hashed as evidence.  In guest mode the report is untouched.
    """
    text = sanitizer.get("report_excerpt") or ""
    if sanitizer.get("mode") != "native-rebuild":
        return text, "none"
    return (
        ADDR_RE.sub("0xREDACTED", text),
        "hex addresses redacted for the repair stage (native-aarch64 report vs "
        "x86_64 target; error-kind text unchanged; raw report kept as evidence)",
    )


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------
def empty_row(case: dict) -> dict:
    return {
        "case_id": case["case_id"],
        "corpus": case["corpus"],
        "dir": case["dir"],
        "fixture_id": case["fixture_id"],
        "defect_class": case["defect_class"],
        "cwe": case["cwe"],
        "case_kinds": case["case_kinds"],
        "has_valid_case": case["has_valid_case"],
        "parameterization": case.get("parameterization"),
        "cases_format": case.get("cases_format"),
        "trigger": case["trigger"],
        "trigger_source": case["trigger_source"],
        "site_evidence": None,
        "input_sha256": case["input_sha256"],
        "hash_binding": case["hash_binding"],
        "binding_checks": case["binding_checks"],
        "sanitizer": None,
        "planner": None,
        "candidate_sha256": None,
        "edit_manifest_sha256": None,
        "observations": None,
        "original_calibration": None,
        "verdict": None,
        "verdict_kind": None,
        "criteria_source": None,
        "verdict_sha256": None,
        "criteria": None,
        "failed_cases": None,
        "outcome": None,
        "stage": "pending",
        "rejected_reason": None,
        "unsupported_reason": None,
        "unmeasured_reason": None,
        "cost": {
            "llm_tokens": None,
            "guest_seconds": 0.0,
            "rounds": 0,
            "retries": 0,
            "verification_calls": 0,
        },
        "evidence_dir": None,
        "errors": [],
    }


def run_case(case: dict, ctx: dict) -> dict:
    row = empty_row(case)
    if case.get("site_evidence"):
        row["site_evidence"] = {
            key: case["site_evidence"].get(key)
            for key in ("path", "sha256", "kind", "site", "target", "function")
        }
    out_dir = ctx["out_dir"]
    out_dir.mkdir(parents=True, exist_ok=True)
    row["evidence_dir"] = rel(out_dir)
    write_json(
        out_dir / "inputs.json",
        {
            "case_id": case["case_id"],
            "corpus": case["corpus"],
            "dir": case["dir"],
            "input_sha256": case["input_sha256"],
            "hash_binding": case["hash_binding"],
            "binding_checks": case["binding_checks"],
            "trigger": case["trigger"],
            "trigger_source": case["trigger_source"],
            "case_kinds": case["case_kinds"],
            "has_valid_case": case["has_valid_case"],
        },
    )

    sanitizer = run_sanitizer_stage(case, ctx, out_dir)
    row["sanitizer"] = {
        key: sanitizer.get(key)
        for key in ("mode", "status", "reason", "report_sha256", "provenance", "guest_seconds")
    }
    row["sanitizer"]["finding"] = (
        {
            key: sanitizer["finding"].get(key)
            for key in (
                "status",
                "error_kind",
                "defect_class",
                "cwe",
                "mechanism",
                "primitive",
                "reason",
            )
        }
        if isinstance(sanitizer.get("finding"), dict)
        else None
    )
    row["cost"]["guest_seconds"] += float(sanitizer.get("guest_seconds") or 0.0)
    row["errors"].extend(sanitizer.get("errors") or [])

    repair = run_repair_stage(case, ctx, sanitizer, out_dir)
    row["planner"] = repair
    live_run = repair.get("live_run") or {}
    candidate = None
    if repair["auto"].get("status") == "patched":
        candidate = Path(repair["auto"]["candidate"])
        row["candidate_sha256"] = repair["auto"].get("candidate_sha256")
        row["cost"]["rounds"] = 1
    if ctx["planner"] == "live":
        live_cost = live_run.get("cost") if isinstance(live_run, dict) else None
        tokens = (live_cost or {}).get("tokens") if isinstance(live_cost, dict) else None
        if isinstance(tokens, dict) and tokens.get("total") is not None:
            row["cost"]["llm_tokens"] = {
                "prompt": tokens.get("prompt"),
                "completion": tokens.get("completion"),
                "total": tokens.get("total"),
            }
            row["cost"]["rounds"] = int((live_cost or {}).get("rounds") or 1)
            row["cost"]["retries"] = int((live_cost or {}).get("retries") or 0)
            row["cost"]["model"] = (live_cost or {}).get("model_id") or (live_cost or {}).get(
                "model_requested"
            )
            row["cost"]["prompt_sha256"] = (live_cost or {}).get("prompt_sha256")
    observations = run_observations(case, ctx, candidate, out_dir)
    if observations.get("status") == "ok":
        row["observations"] = {
            "format": observations.get("format") or "ObservationV1",
            "original_sha256": observations.get("original_sha256"),
            "candidate_sha256": observations.get("candidate_sha256"),
            "guest_wall_seconds": observations.get("guest_wall_seconds"),
            "original_duration_ms": observations.get("original_duration_ms"),
            "candidate_duration_ms": observations.get("candidate_duration_ms"),
        }
        row["cost"]["guest_seconds"] += float(observations.get("guest_seconds") or 0.0)
        if observations.get("format") == "cve-cases-observations-v1":
            calibration = observations["calibration"]
        else:
            calibration = check_original_calibration(case["cases_doc"], observations["original"])
        row["original_calibration"] = calibration
        if not calibration["matched"]:
            row["errors"].append(
                "original calibration mismatch: " + "; ".join(calibration["problems"][:5])
            )
    else:
        row["errors"].append(str(observations.get("reason")))
        row["original_calibration"] = {
            "source": "frozen expected_original",
            "cases_total": len(case["cases_doc"].get("cases", [])),
            "cases_checked": 0,
            "matched": False,
            "problems": ["no original observations"],
        }

    verdict = run_verdict_stage(case, ctx, observations, candidate, out_dir)
    row["verdict"] = verdict.get("verdict")
    row["verdict_kind"] = verdict.get("verdict_kind")
    row["criteria_source"] = verdict.get("criteria_source")
    row["verdict_sha256"] = verdict.get("verdict_sha256")
    row["failed_cases"] = verdict.get("failed_cases")
    if verdict.get("verdict") is not None:
        row["cost"]["verification_calls"] = 1

    # ---- outcome mapping (protocol: rejected is the only failure) ----
    if row["verdict"] == "verified":
        row["outcome"] = "verified"
        row["stage"] = "verified"
    elif row["verdict"] == "rejected":
        row["outcome"] = "rejected"
        row["stage"] = "rejected"
        row["rejected_reason"] = _classify_rejected(
            json.loads(Path(verdict["verdict_path"]).read_text(encoding="utf-8"))
        )
    elif row["verdict"] == "unverified":
        row["outcome"] = "unverified"
        row["stage"] = "unverified"
        row["unmeasured_reason"] = "case oracle could not validate the observations"
    elif live_run and classify_live_run(live_run)["outcome"] == "unsupported":
        classified = classify_live_run(live_run)
        row["outcome"] = "unsupported"
        row["stage"] = classified["stage"]
        row["unsupported_reason"] = classified.get("unsupported_reason")
    elif live_run and classify_live_run(live_run)["outcome"] == "rejected":
        classified = classify_live_run(live_run)
        row["outcome"] = "rejected"
        row["stage"] = classified["stage"]
        row["rejected_reason"] = classified.get("rejected_reason")
    elif live_run and classify_live_run(live_run)["outcome"] == "error":
        classified = classify_live_run(live_run)
        row["outcome"] = "error"
        row["stage"] = classified["stage"]
        row["unmeasured_reason"] = classified.get("unmeasured_reason")
    elif repair["auto"].get("status") == "unsupported":
        row["outcome"] = "unsupported"
        row["stage"] = "repair"
        row["unsupported_reason"] = repair["auto"].get("reason")
    elif sanitizer.get("status") == "unsupported":
        row["outcome"] = "unsupported"
        row["stage"] = "sanitizer"
        row["unsupported_reason"] = "sanitizer report did not route: " + str(
            sanitizer.get("reason")
        )
    elif sanitizer.get("status") == "off":
        row["outcome"] = "unsupported"
        row["stage"] = "sanitizer"
        row["unsupported_reason"] = str(sanitizer.get("reason"))
    elif repair["auto"].get("status") in ("error", "blocked"):
        row["outcome"] = "error"
        row["stage"] = "repair"
        row["unmeasured_reason"] = "compile/repair: " + str(repair["auto"].get("reason"))
    elif ctx["planner"] == "live" or repair["auto"].get("status") == "skipped":
        row["outcome"] = "error"
        row["stage"] = "live_plan"
        row["unmeasured_reason"] = "live plan not executed: " + str(
            repair["auto"].get("reason") or repair["live"].get("reason")
        )
    else:
        row["outcome"] = "error"
        row["stage"] = "unknown"
        row["unmeasured_reason"] = "case produced no verdict and no explicit unsupported reason"

    tokens = row["cost"].get("llm_tokens")
    cost = {
        "case_id": case["case_id"],
        "llm_tokens": tokens,
        "llm_tokens_note": (
            "measured by benchmark/b-line/tools/run_live_repair.py (the single wired live "
            "entry point) and copied from its cost.json; null means no per-case live "
            "provider call was made - never estimated"
        ),
        "llm_model": row["cost"].get("model"),
        "llm_prompt_sha256": row["cost"].get("prompt_sha256"),
        "guest_seconds": round(float(row["cost"]["guest_seconds"]), 3),
        "rounds": int(row["cost"]["rounds"]),
        "retries": int(row["cost"].get("retries") or 0),
        "verification_calls": int(row["cost"]["verification_calls"]),
        "sanitizer_mode": sanitizer.get("mode"),
        "planner": ctx["planner"],
        "provider": repair["live"],
        "model": repair["live"].get("model_env") or "none",
        "prompt_sha256": repair["auto"].get("prompt_sha256"),
        "candidate_sha256": row["candidate_sha256"],
        "explanation": (
            "cost components: llm_tokens (null = no live call), guest_seconds (in-guest "
            "measured durations), rounds (candidate builds fed back to verification)"
        ),
    }
    write_json(out_dir / "cost.json", cost)
    row["cost"] = {
        "llm_tokens": cost["llm_tokens"],
        "guest_seconds": cost["guest_seconds"],
        "rounds": cost["rounds"],
        "retries": cost["retries"],
        "verification_calls": cost["verification_calls"],
    }
    row["guest"] = ctx.get("guest")
    row["sanitizer_mode"] = ctx["sanitizer_mode"]
    row["planner_name"] = ctx["planner"]
    write_json(out_dir / "case-result.json", row)
    return row


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case-dir", required=True, type=Path, help="prepared case directory")
    parser.add_argument("--corpus", default="juliet", choices=("juliet", "cve"))
    parser.add_argument("--case-id", default=None)
    parser.add_argument("--out", type=Path, default=None, help="per-case evidence directory")
    parser.add_argument("--out-root", type=Path, default=DEFAULT_OUT_ROOT)
    parser.add_argument("--stage-root", type=Path, default=DEFAULT_STAGE_ROOT)
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--limactl", default="limactl")
    parser.add_argument("--vm", default="binaryrepair")
    parser.add_argument("--python", default=sys.executable)
    parser.add_argument("--now", default=DEFAULT_NOW)
    parser.add_argument(
        "--planner",
        choices=("auto", "live"),
        default="auto",
        help=(
            "auto = deterministic template candidate; live = real provider call via "
            "tools/run_live_repair.py"
        ),
    )
    parser.add_argument(
        "--sanitizer-mode",
        choices=("native-rebuild", "guest", "record", "off"),
        default="native-rebuild",
    )
    parser.add_argument("--report-file", type=Path, default=None)
    parser.add_argument("--timeout", type=float, default=10.0, help="per-guest-case timeout (s)")
    parser.add_argument("--guest-timeout", type=float, default=300.0)
    parser.add_argument("--host-timeout", type=float, default=600.0)
    parser.add_argument("--live-model", default="deepseek-flash", help="model for --planner live")
    parser.add_argument("--live-key-file", type=Path, default=None)
    parser.add_argument(
        "--live-dry-run",
        action="store_true",
        help="assemble the live prompt only (no provider call); records cost tokens=null",
    )
    parser.add_argument("--skip-guest", action="store_true")
    args = parser.parse_args(argv)

    ctx = {
        "limactl": args.limactl,
        "vm": args.vm,
        "python": args.python,
        "now": args.now,
        "planner": args.planner,
        "sanitizer_mode": args.sanitizer_mode,
        "live_model": args.live_model,
        "live_key_file": args.live_key_file,
        "live_dry_run": bool(args.live_dry_run),
        "report_file": args.report_file,
        "timeout": args.timeout,
        "guest_timeout": args.guest_timeout,
        "host_timeout": args.host_timeout,
        "skip_guest": bool(args.skip_guest),
        "out_dir": (
            args.out or (args.out_root / _safe_id(args.case_id or args.case_dir.name))
        ).resolve(),
        "stage_run": (
            args.stage_root
            / (args.run_id or ("run-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())))
        ).resolve(),
    }
    try:
        case = load_case(args.case_dir.resolve(), args.corpus, args.case_id)
    except CorpusCaseError as exc:
        print(json.dumps({"status": "corpus_error", "case": str(args.case_dir), "error": str(exc)}))
        return 2
    try:
        ctx["guest"] = guest_preflight(ctx)
    except BlineError as exc:
        print(json.dumps({"status": "infra_error", "error": str(exc)}))
        return 2
    row = run_case(case, ctx)
    print(
        json.dumps(
            {
                "status": "ok",
                "case_id": row["case_id"],
                "outcome": row["outcome"],
                "verdict": row["verdict"],
                "verdict_kind": row["verdict_kind"],
                "candidate_sha256": row["candidate_sha256"],
                "evidence_dir": row["evidence_dir"],
                "guest": ctx.get("guest"),
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
