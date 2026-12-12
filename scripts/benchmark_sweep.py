#!/usr/bin/env python3
"""A-line benchmark sweep harness (#123).

For every case of a directory-based corpus this harness runs the real,
deterministic offline chain and records the frozen four-metric report:

  1. 'pipeline.analyze'   -> disassembly.json + finding.json
  2. a deterministic template FixPlanV2/FixPlanV3 built with the helpers of
     'scripts/demo_multiclass.py' (NOT model output; no provider is called;
     LLM tokens = 0)
  3. 'pipeline.repair.apply_plan' -> candidate.elf + edit-manifest.json
  4. 'guest/run_cases.py' inside the Lima guest for original and candidate
     (the guest runs from a guest-local /tmp copy; observations come back
     base64-encoded)
  5. 'pipeline.verify.verdict' (multi-class path) -> VerdictV1 with a pinned
     '--now', so 'verdict_sha256' is reproducible
  6. the harness re-measures the frozen case ground truth independently of the
     verifier and aggregates repair rate / unsupported rate / precision / cost

The macOS host NEVER executes an ELF. Only the Lima guest
('limactl shell <vm> -- ...') runs vuln.elf / candidate.elf.

Corpus protocol: benchmark/protocol/corpus-manifest.schema.json and the frozen
metric definitions in benchmark/protocol/metrics.md (protocol v1).

Modes
-----
manifest
    '--corpus benchmark/a-line' (default) reads '<corpus>/manifest.json',
    validates it against the manifest schema and re-verifies the declared
    SHA-256 of vuln.elf, contract.json, cases/cases.json and
    fixture-manifest.json before any case is used.
registry-discovery
    When no manifest exists but '<corpus>/registry.json' does (the six
    repository fixtures), the harness reads the registry instead. This exists
    so the chain can be validated before the A-line corpus lands; the report
    records the mode.

Examples
--------
    python scripts/benchmark_sweep.py \
        --corpus benchmark/a-line --out benchmark/report/a-line

    python scripts/benchmark_sweep.py \
        --corpus fixtures --out var/harness-smoke \
        --cases heap-overflow-01,null-deref-01,over-read-01

    python scripts/benchmark_sweep.py \
        --corpus benchmark/a-line --out var/static-only --skip-guest
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import re
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.verify.canonical import verdict_sha256 as _verdict_sha256  # noqa: E402
from scripts.demo_multiclass import (  # noqa: E402
    build_plan,
    build_template_finding,
    build_template_plan,
)

DEFAULT_CORPUS = ROOT / "benchmark" / "a-line"
DEFAULT_OUT = ROOT / "benchmark" / "report" / "a-line"
PROTOCOL_DIR = ROOT / "benchmark" / "protocol"
METRICS_DOC = PROTOCOL_DIR / "metrics.md"
MANIFEST_SCHEMA = PROTOCOL_DIR / "corpus-manifest.schema.json"
DEFAULT_NOW = "2026-12-12T00:00:00Z"

REQUIRED_FILES = ("contract.json", "fixture-manifest.json", "vuln.elf", "cases/cases.json")
HASH_KEYS = ("vuln.elf", "contract.json", "cases/cases.json", "fixture-manifest.json")

VERIFIED_WORD = "verified_against_stated_criteria"
VERDICT_WORDS = (
    "verified_against_stated_criteria",
    "rejected",
    "unverified",
    "unsupported",
    "error",
)
OUTCOME_MAP = {
    "verified_against_stated_criteria": "verified",
    "rejected": "rejected",
    "unverified": "unverified",
    "unsupported": "unsupported",
    "error": "error",
}
OUTCOMES = ("verified", "rejected", "unverified", "unsupported", "error")
REJECTED_CATEGORIES = ("cases", "certificate", "compile")

MARK_ORIG_BEGIN = "===BENCH_SWEEP_ORIGINAL_BEGIN==="
MARK_ORIG_END = "===BENCH_SWEEP_ORIGINAL_END==="
MARK_CAND_BEGIN = "===BENCH_SWEEP_CANDIDATE_BEGIN==="
MARK_CAND_END = "===BENCH_SWEEP_CANDIDATE_END==="


class HarnessError(RuntimeError):
    """Infrastructure failure: the run cannot produce honest numbers."""


class CorpusCaseError(RuntimeError):
    """One corpus entry is unusable (excluded, reported in corpus_errors)."""


class GuestError(RuntimeError):
    """The guest execution/observation transport failed for one case."""


# ---------------------------------------------------------------------------
# Small deterministic helpers
# ---------------------------------------------------------------------------
def sha256_file(path: Path) -> str:
    """Return the SHA-256 of a file's bytes."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_json(path: Path) -> Any:
    """Read one JSON document, failing loudly (never silently defaulting)."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise HarnessError("cannot read " + str(path) + ": " + str(exc)) from exc
    except json.JSONDecodeError as exc:
        raise HarnessError("invalid JSON in " + str(path) + ": " + str(exc)) from exc


def _rel(path: Path | None) -> str | None:
    """Render a path relative to the repository root when possible."""
    if path is None:
        return None
    try:
        return str(path.resolve().relative_to(ROOT))
    except ValueError:
        return str(path.resolve())


def _safe_id(value: str) -> str:
    """Return a filesystem/guest-safe token derived from a case id."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._-")
    return cleaned or ("case-" + hashlib.sha256(value.encode()).hexdigest()[:12])


def _tail(text: str, limit: int = 1200) -> str:
    """Return the tail of a command log, bounded for the report."""
    text = (text or "").strip()
    return text if len(text) <= limit else "..." + text[-limit:]


def _last_json_line(text: str) -> dict | None:
    """Return the last line of stdout that parses as a JSON object."""
    for line in reversed((text or "").strip().splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict):
            return payload
    return None


def _fraction(numerator: int, denominator: int) -> dict[str, Any]:
    """Return the frozen integer-fraction shape (value is null when undefined)."""
    return {
        "numerator": numerator,
        "denominator": denominator,
        "value": round(numerator / denominator, 6) if denominator else None,
    }


# ---------------------------------------------------------------------------
# Corpus loading (manifest mode / registry-discovery mode)
# ---------------------------------------------------------------------------
def _resolve_case_dir(case: dict, manifest_dir: Path, corpus: Path) -> Path | None:
    """Resolve a manifest dir against the manifest dir, corpus and repo root."""
    rel = str(case.get("dir") or "")
    if not rel:
        return None
    for base in (manifest_dir, corpus, ROOT):
        candidate = base / rel
        if candidate.is_dir():
            return candidate.resolve()
    return None


def _validate_manifest_schema(document: dict) -> list[str]:
    """Validate the corpus manifest against the frozen schema when available."""
    if not MANIFEST_SCHEMA.is_file():
        return ["manifest schema not found at " + str(_rel(MANIFEST_SCHEMA))]
    try:
        import jsonschema
    except ImportError as exc:  # pragma: no cover - requirements include jsonschema
        raise HarnessError("jsonschema is required to validate the corpus manifest") from exc
    schema = load_json(MANIFEST_SCHEMA)
    validator = jsonschema.Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(document), key=lambda err: list(err.absolute_path))
    return [
        "/".join(str(part) for part in error.absolute_path) + ": " + error.message
        for error in errors[:20]
    ]


def load_corpus(corpus: Path, manifest: Path) -> tuple[str, list[dict], dict]:
    """Return (mode, cases, corpus_info) for a manifest or fixture registry."""
    corpus = corpus.resolve()
    if manifest.is_file():
        document = load_json(manifest)
        if not isinstance(document, dict):
            raise HarnessError("corpus manifest " + str(manifest) + " is not a JSON object")
        schema_errors = _validate_manifest_schema(document)
        if schema_errors:
            raise HarnessError(
                "corpus manifest does not match "
                + str(_rel(MANIFEST_SCHEMA))
                + ": "
                + "; ".join(schema_errors)
            )
        cases: list[dict] = []
        seen: set[str] = set()
        for entry in document["cases"]:
            case_id = entry.get("case_id") or entry.get("id")
            if not isinstance(case_id, str) or not case_id:
                raise HarnessError("corpus manifest has a case without case_id")
            if case_id in seen:
                raise HarnessError("duplicate case_id in corpus manifest: " + case_id)
            seen.add(case_id)
            declared = entry.get("sha256") or {}
            cases.append(
                {
                    "case_id": case_id,
                    "dir": entry.get("dir"),
                    "case_dir": _resolve_case_dir(entry, manifest.parent, corpus),
                    "defect_class": entry.get("class") or entry.get("defect_class"),
                    "cwe": entry.get("cwe"),
                    "expected_sha256": dict(declared),
                    "hash_binding": (
                        "manifest"
                        if all(key in declared for key in HASH_KEYS)
                        else ("manifest_partial" if declared else "computed")
                    ),
                }
            )
        info = {
            "mode": "manifest",
            "manifest": _rel(manifest),
            "manifest_sha256": sha256_file(manifest),
            "corpus_name": document.get("corpus"),
            "cases_declared": len(document["cases"]),
            "generated_at": document.get("generated_at"),
            "generator": document.get("generator"),
        }
        return "manifest", cases, info

    registry_path = corpus / "registry.json"
    if registry_path.is_file():
        registry = load_json(registry_path)
        cases = []
        for entry in registry.get("fixtures", []):
            case_id = entry.get("fixture_id")
            if not isinstance(case_id, str) or not case_id:
                raise HarnessError("registry entry without fixture_id in " + str(registry_path))
            case_dir = corpus / case_id
            cases.append(
                {
                    "case_id": case_id,
                    "dir": case_id,
                    "case_dir": case_dir.resolve() if case_dir.is_dir() else None,
                    "defect_class": entry.get("defect_class"),
                    "cwe": entry.get("cwe"),
                    "expected_sha256": {},
                    "hash_binding": "fixture-self-bound",
                }
            )
        info = {
            "mode": "registry-discovery",
            "manifest": None,
            "manifest_sha256": None,
            "corpus_name": corpus.name,
            "cases_declared": len(cases),
            "registry": _rel(registry_path),
            "registry_sha256": sha256_file(registry_path),
        }
        return "registry-discovery", cases, info

    raise HarnessError(
        "no corpus manifest found: "
        + str(manifest)
        + " (and no registry.json under "
        + str(corpus)
        + "); pass --manifest"
    )


def select_cases(cases: list[dict], names: str | None, limit: int | None) -> list[dict]:
    """Apply the --cases filter and --limit to the loaded cases."""
    selected = cases
    if names:
        wanted = [name.strip() for name in names.split(",") if name.strip()]
        known = {case["case_id"] for case in cases}
        missing = [name for name in wanted if name not in known]
        if missing:
            raise HarnessError("unknown case id(s): " + ", ".join(missing))
        selected = [case for case in cases if case["case_id"] in wanted]
    if limit is not None:
        if limit <= 0:
            raise HarnessError("--limit must be a positive integer")
        selected = selected[:limit]
    if not selected:
        raise HarnessError("no cases selected")
    return selected


# ---------------------------------------------------------------------------
# Per-case staging and hash binding
# ---------------------------------------------------------------------------
def prepare_case(case: dict, ctx: dict) -> dict:
    """Stage one read-only case copy, verify hashes and build the registry shim."""
    if case.get("case_dir") is None:
        raise CorpusCaseError("case directory not found for dir=" + repr(case.get("dir")))
    source = Path(case["case_dir"])
    stage_root = ctx["out"] / "_work" / _safe_id(case["case_id"])
    fixture = stage_root / "fixture"
    if stage_root.exists():
        shutil.rmtree(stage_root)
    fixture.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(source, fixture)

    missing = [name for name in REQUIRED_FILES if not (fixture / name).is_file()]
    if missing:
        raise CorpusCaseError("missing required file(s): " + ", ".join(missing))

    try:
        computed = {key: sha256_file(fixture / key) for key in HASH_KEYS}
    except OSError as exc:
        raise CorpusCaseError("cannot hash case input: " + str(exc)) from exc
    declared = case.get("expected_sha256") or {}
    problems: list[str] = []
    for key, want in declared.items():
        path = fixture / key
        if not path.is_file():
            problems.append("declared sha256 for missing file " + repr(key))
            continue
        got = sha256_file(path)
        if got != want:
            problems.append("sha256 mismatch for " + key + ": " + got + " != " + str(want))
    if problems:
        raise CorpusCaseError("; ".join(problems))

    try:
        contract = load_json(fixture / "contract.json")
        manifest = load_json(fixture / "fixture-manifest.json")
        cases_doc = load_json(fixture / "cases" / "cases.json")
    except HarnessError as exc:
        raise CorpusCaseError(str(exc)) from exc
    if (
        not isinstance(contract, dict)
        or not isinstance(manifest, dict)
        or not isinstance(cases_doc, dict)
    ):
        raise CorpusCaseError("contract/manifest/cases must be JSON objects")
    fixture_id = manifest.get("fixture_id")
    if not isinstance(fixture_id, str) or not fixture_id:
        raise CorpusCaseError("fixture-manifest.json has no fixture_id")
    if contract.get("fixture_id") != fixture_id:
        raise CorpusCaseError(
            "contract fixture_id "
            + repr(contract.get("fixture_id"))
            + " != manifest "
            + repr(fixture_id)
        )
    if cases_doc.get("fixture_id") != fixture_id:
        raise CorpusCaseError(
            "cases fixture_id "
            + repr(cases_doc.get("fixture_id"))
            + " != manifest "
            + repr(fixture_id)
        )

    if not declared:
        # registry-discovery mode: bind against the fixture's own frozen declarations
        contract_sha = contract.get("binary_sha256")
        if contract_sha and computed["vuln.elf"] != contract_sha:
            raise CorpusCaseError(
                "vuln.elf sha256 "
                + computed["vuln.elf"]
                + " != contract.binary_sha256 "
                + str(contract_sha)
            )
        declared_cases = (manifest.get("cases") or {}).get("sha256")
        if declared_cases and computed["cases/cases.json"] != declared_cases:
            raise CorpusCaseError(
                "cases/cases.json sha256 "
                + computed["cases/cases.json"]
                + " != fixture-manifest.cases.sha256 "
                + str(declared_cases)
            )

    registry_entry = {
        "fixture_id": fixture_id,
        "defect_class": contract.get("defect_class"),
        "cwe": contract.get("cwe"),
        "contract_schema": contract.get("schema_version"),
        "manifest_schema": manifest.get("schema_version"),
        "primitives": (manifest.get("repair") or {}).get("primitives", []),
        "evidence": "benchmark-sweep",
    }
    (stage_root / "registry.json").write_text(
        json.dumps({"schema_version": 1, "fixtures": [registry_entry]}, indent=2, sort_keys=True)
        + "\n",
        encoding="utf-8",
    )
    return {
        "fixture": fixture,
        "fixture_id": fixture_id,
        "contract": contract,
        "manifest": manifest,
        "cases": cases_doc,
        "input_sha256": computed,
        "hash_binding": case.get("hash_binding") or "computed",
    }


# ---------------------------------------------------------------------------
# Deterministic template plan (offline; no provider)
# ---------------------------------------------------------------------------
def build_offline_plan(prepared: dict, analysis_dir: Path, out_dir: Path) -> dict:
    """Build the deterministic template plan for one case, or raise CorpusCaseError."""
    fixture = prepared["fixture"]
    contract = prepared["contract"]
    manifest = prepared["manifest"]
    fixture_id = prepared["fixture_id"]
    primitive = (manifest.get("repair") or {}).get("default_primitive")
    if not isinstance(primitive, str) or not primitive:
        raise CorpusCaseError("fixture-manifest repair.default_primitive is missing")
    finding_path = analysis_dir / "finding.json"
    if not finding_path.is_file():
        raise CorpusCaseError("analysis did not produce finding.json")
    finding = load_json(finding_path)
    contract_bytes = (fixture / "contract.json").read_bytes()
    entry = {
        "fixture_id": fixture_id,
        "defect_class": contract.get("defect_class"),
        "cwe": contract.get("cwe"),
    }
    plan_path = out_dir / "plan.json"
    finding_v3_path: Path | None = None
    if primitive == "dsl_site_guard":
        template_path = fixture / "cases" / "template-guard.json"
        if not template_path.is_file():
            raise CorpusCaseError(
                "dsl_site_guard case has no human-authored cases/template-guard.json"
            )
        template = load_json(template_path)
        view_path = analysis_dir / "disassembly.json"
        if not view_path.is_file():
            raise CorpusCaseError("analysis did not produce disassembly.json")
        view = load_json(view_path)
        plan = build_template_plan(
            fixture_id, entry, contract, manifest, finding, template, contract_bytes
        )
        finding_v3 = build_template_finding(fixture_id, contract, finding, template, view)
        finding_v3_path = out_dir / "finding-v3.json"
        finding_v3_path.write_text(json.dumps(finding_v3, indent=2) + "\n", encoding="utf-8")
        plan_format = 3
    else:
        plan = build_plan(fixture_id, entry, contract, manifest, finding, contract_bytes)
        plan_format = 2
    plan_path.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    return {
        "plan_path": plan_path,
        "finding_v3_path": finding_v3_path,
        "plan_format": plan_format,
        "plan_model": plan.get("model"),
        "primitive": primitive,
    }


# ---------------------------------------------------------------------------
# Subprocess plumbing
# ---------------------------------------------------------------------------
def run_host(
    command: list[Any],
    *,
    allow: tuple[int, ...] | None = (0,),
    timeout: float = 600.0,
) -> subprocess.CompletedProcess:
    """Run one host-side tool (never an ELF) and return the completed process."""
    argv = [str(part) for part in command]
    try:
        proc = subprocess.run(
            argv,
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise HarnessError("command not found: " + argv[0]) from exc
    except subprocess.TimeoutExpired as exc:
        raise HarnessError(
            "command timed out after " + str(timeout) + "s: " + " ".join(argv[:4])
        ) from exc
    if allow is not None and proc.returncode not in allow:
        raise HarnessError(
            "command failed (exit "
            + str(proc.returncode)
            + "): "
            + " ".join(argv)
            + "\nstdout: "
            + _tail(proc.stdout)
            + "\nstderr: "
            + _tail(proc.stderr)
        )
    return proc


# ---------------------------------------------------------------------------
# Guest execution (the only place an ELF runs)
# ---------------------------------------------------------------------------
def guest_preflight(ctx: dict) -> dict:
    """Check the Lima guest, the guest python and that run_cases.py is readable."""
    runner = ROOT / "guest" / "run_cases.py"
    script = "\n".join(
        [
            "set -euo pipefail",
            "uname -s",
            "uname -m",
            "uname -r",
            "python3 -c 'import sys; print(sys.version.split()[0])'",
            "test -r " + shlex.quote(str(runner)) + " && echo RUN_CASES_READABLE",
        ]
    )
    proc = run_host(
        [ctx["limactl"], "shell", ctx["vm"], "--", "bash", "-lc", script],
        timeout=120.0,
    )
    lines = [line for line in (proc.stdout or "").strip().splitlines() if line.strip()]
    if len(lines) < 5 or lines[-1].strip() != "RUN_CASES_READABLE":
        raise HarnessError(
            "guest preflight failed; expected 5 probe lines, got: " + _tail(proc.stdout, 600)
        )
    return {
        "uname_s": lines[0].strip(),
        "machine": lines[1].strip(),
        "kernel": lines[2].strip(),
        "python": lines[3].strip(),
        "run_cases_readable": True,
        "vm": ctx["vm"],
        "limactl": ctx["limactl"],
    }


def _extract_b64(text: str, begin: str, end: str) -> bytes:
    """Extract one base64 payload delimited by unique markers."""
    start = text.find(begin)
    if start < 0:
        raise GuestError("missing marker " + begin)
    start += len(begin)
    stop = text.find(end, start)
    if stop < 0:
        raise GuestError("missing marker " + end)
    payload = "".join(text[start:stop].split())
    try:
        return base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise GuestError("invalid base64 payload: " + str(exc)) from exc


def run_guest_case(prepared: dict, candidate: Path, ctx: dict, case_out: Path) -> dict:
    """Run original and candidate in the guest and return the observations."""
    tmp = "/tmp/bp-sweep/" + _safe_id(prepared["fixture_id"])
    runner = ROOT / "guest" / "run_cases.py"
    fixture = prepared["fixture"]
    timeout = ctx["timeout"]
    script = "\n".join(
        [
            "set -euo pipefail",
            "rm -rf " + shlex.quote(tmp),
            "mkdir -p " + shlex.quote(tmp) + "/fixture",
            "cp -R " + shlex.quote(str(fixture)) + "/. " + shlex.quote(tmp) + "/fixture/",
            "chmod +x " + shlex.quote(tmp) + "/fixture/vuln.elf",
            "python3 "
            + shlex.quote(str(runner))
            + " --fixture "
            + shlex.quote(tmp)
            + "/fixture --out "
            + shlex.quote(tmp)
            + "/original.json --timeout "
            + str(timeout)
            + " >/dev/null",
            "cp " + shlex.quote(str(candidate)) + " " + shlex.quote(tmp) + "/candidate.elf",
            "chmod +x " + shlex.quote(tmp) + "/candidate.elf",
            "python3 "
            + shlex.quote(str(runner))
            + " --fixture "
            + shlex.quote(tmp)
            + "/fixture --elf "
            + shlex.quote(tmp)
            + "/candidate.elf --out "
            + shlex.quote(tmp)
            + "/candidate.json --timeout "
            + str(timeout)
            + " >/dev/null",
            "echo " + MARK_ORIG_BEGIN,
            "base64 -w0 " + shlex.quote(tmp) + "/original.json",
            "echo",
            "echo " + MARK_ORIG_END,
            "echo " + MARK_CAND_BEGIN,
            "base64 -w0 " + shlex.quote(tmp) + "/candidate.json",
            "echo",
            "echo " + MARK_CAND_END,
        ]
    )
    started = time.monotonic()
    try:
        proc = subprocess.run(
            [ctx["limactl"], "shell", ctx["vm"], "--", "bash", "-lc", script],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=ctx["guest_timeout"],
            check=False,
        )
    except FileNotFoundError as exc:
        raise HarnessError("limactl not found: " + ctx["limactl"]) from exc
    except subprocess.TimeoutExpired as exc:
        raise HarnessError("guest run timed out for " + prepared["fixture_id"]) from exc
    wall = time.monotonic() - started
    if proc.returncode != 0:
        raise GuestError(
            "limactl shell failed (exit "
            + str(proc.returncode)
            + "): "
            + _tail(proc.stderr or proc.stdout)
        )
    original = json.loads(_extract_b64(proc.stdout, MARK_ORIG_BEGIN, MARK_ORIG_END))
    candidate_obs = json.loads(_extract_b64(proc.stdout, MARK_CAND_BEGIN, MARK_CAND_END))
    guest_dir = case_out / "guest"
    guest_dir.mkdir(parents=True, exist_ok=True)
    orig_path = guest_dir / "original.json"
    cand_path = guest_dir / "candidate.json"
    orig_path.write_text(json.dumps(original, indent=2) + "\n", encoding="utf-8")
    cand_path.write_text(json.dumps(candidate_obs, indent=2) + "\n", encoding="utf-8")
    return {
        "original": original,
        "candidate": candidate_obs,
        "original_path": orig_path,
        "candidate_path": cand_path,
        "wall_seconds": round(wall, 3),
    }


def validate_observations(prepared: dict, observations: dict) -> None:
    """Check the runner's two observation documents against the case set."""
    cases_doc = prepared["cases"]
    ids = {case["id"] for case in cases_doc.get("cases", [])}
    expected = {
        "original": prepared["input_sha256"]["vuln.elf"],
        "candidate": prepared.get("candidate_sha256"),
    }
    for label in ("original", "candidate"):
        document = observations[label]
        if not isinstance(document, dict) or document.get("schema_version") != 1:
            raise GuestError(label + " observations are not ObservationV1")
        binary = document.get("binary") or {}
        want = expected.get(label)
        if want and binary.get("sha256") != want:
            raise GuestError(
                label
                + " observation binary sha256 "
                + str(binary.get("sha256"))
                + " != "
                + str(want)
            )
        observed_ids = {row.get("id") for row in document.get("cases", [])}
        if observed_ids != ids:
            raise GuestError(
                label
                + " observation case ids differ from cases/cases.json (missing "
                + str(sorted(ids - observed_ids))
                + ", extra "
                + str(sorted(observed_ids - ids))
                + ")"
            )


# ---------------------------------------------------------------------------
# Independent controlled ground truth (deliberately not pipeline.verify code)
# ---------------------------------------------------------------------------
def _expected_problems(expected: dict, observed: dict) -> list[str]:
    """Compare one observation against the declared expectation fields only."""
    problems: list[str] = []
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


def evaluate_ground_truth(cases_doc: dict, original: dict, candidate: dict) -> dict:
    """Measure the frozen A-line ground truth from the raw observations."""
    cases = cases_doc.get("cases") or []
    if not cases:
        return {
            "source": None,
            "measurable": False,
            "conforms": False,
            "reason": "empty case set",
            "problems": [],
        }
    declared = all(
        isinstance(case.get("expected_original"), dict)
        and isinstance(case.get("expected_candidate"), dict)
        for case in cases
    )
    if not declared:
        return {
            "source": None,
            "measurable": False,
            "conforms": False,
            "reason": "no frozen case expectations: ground truth not measurable",
            "problems": [],
        }
    original_map = {row.get("id"): row for row in original.get("cases", [])}
    candidate_map = {row.get("id"): row for row in candidate.get("cases", [])}
    problems: list[str] = []
    measurable = True
    conforms = True
    for case in cases:
        case_id = case["id"]
        expected_original = case["expected_original"]
        expected_candidate = case["expected_candidate"]
        observed_original = original_map.get(case_id)
        observed_candidate = candidate_map.get(case_id)
        if observed_original is None or observed_candidate is None:
            measurable = False
            conforms = False
            problems.append(case_id + ": missing observation")
            continue
        if expected_original.get("crash_or_undefined") or expected_candidate.get(
            "crash_or_undefined"
        ):
            measurable = False
            problems.append(
                case_id + ": expectation is crash_or_undefined; conformance not measurable"
            )
            continue
        original_problems = _expected_problems(expected_original, observed_original)
        if original_problems:
            measurable = False
            problems.append(
                case_id
                + ": original does not match frozen expectation: "
                + "; ".join(original_problems)
            )
        candidate_problems = _expected_problems(expected_candidate, observed_candidate)
        if candidate_problems:
            conforms = False
            problems.append(
                case_id
                + ": candidate does not match frozen expectation: "
                + "; ".join(candidate_problems)
            )
        if observed_candidate.get("signal") is not None and "signal" not in expected_candidate:
            conforms = False
            problems.append(
                case_id + ": candidate crashed with signal " + str(observed_candidate.get("signal"))
            )
        if observed_candidate.get("timed_out") and "timed_out" not in expected_candidate:
            conforms = False
            problems.append(case_id + ": candidate timed out")
    return {
        "source": "frozen_case_set",
        "measurable": measurable,
        "conforms": bool(measurable and conforms),
        "cases_total": len(cases),
        "problems": problems,
    }


# ---------------------------------------------------------------------------
# Verdict
# ---------------------------------------------------------------------------
def classify_rejection(criteria: dict[str, str]) -> str:
    """Return the frozen rejected category (cases wins over certificate)."""
    if (
        criteria.get("V2-valid-behaviour") == "fail"
        or criteria.get("V3-invalid-response") == "fail"
    ):
        return "cases"
    return "certificate"


def run_verdict(
    prepared: dict, row: dict, observations: dict | None, ctx: dict, case_out: Path
) -> None:
    """Run pipeline.verify.verdict and fill the row's verdict fields."""
    fixture = prepared["fixture"]
    candidate = case_out / "artifacts" / "candidate.elf"
    edit_manifest = case_out / "artifacts" / "edit-manifest.json"
    verdict_path = case_out / "verdict.json"
    command = [
        ctx["python"],
        "-m",
        "pipeline.verify.verdict",
        "--fixture-dir",
        fixture,
        "--contract",
        fixture / "contract.json",
        "--cases",
        fixture / "cases" / "cases.json",
        "--manifest",
        edit_manifest,
        "--original-elf",
        fixture / "vuln.elf",
        "--candidate-elf",
        candidate,
        "--now",
        ctx["now"],
        "--out",
        verdict_path,
    ]
    if observations is not None:
        command.extend(["--observations", observations["candidate_path"]])
    row["cost"]["verification_calls"] = 1
    proc = run_host(command, allow=None)
    if proc.returncode not in (0, 1):
        row["stage"] = "verify"
        row["outcome"] = "error"
        row["errors"].append(
            "verifier exited " + str(proc.returncode) + ": " + _tail(proc.stderr or proc.stdout)
        )
        return
    if not verdict_path.is_file():
        row["stage"] = "verify"
        row["outcome"] = "error"
        row["errors"].append("verifier wrote no verdict.json: " + _tail(proc.stderr))
        return
    verdict = load_json(verdict_path)
    word = verdict.get("verdict")
    row["verdict"] = word
    row["criteria"] = {
        criterion.get("id"): criterion.get("status") for criterion in verdict.get("criteria", [])
    }
    local_sha = _verdict_sha256(verdict)
    printed = _last_json_line(proc.stdout) or {}
    printed_sha = printed.get("verdict_sha256")
    if printed_sha and printed_sha != local_sha:
        row["errors"].append(
            "verifier stdout verdict_sha256 "
            + str(printed_sha)
            + " != local recomputation "
            + local_sha
        )
    row["verdict_sha256"] = local_sha
    outcome = OUTCOME_MAP.get(word)
    if outcome is None:
        row["stage"] = "verify"
        row["outcome"] = "error"
        row["errors"].append("verdict word outside the vocabulary: " + repr(word))
        return
    row["stage"] = outcome
    row["outcome"] = outcome
    if outcome == "rejected":
        row["rejected_reason"] = classify_rejection(row["criteria"])


# ---------------------------------------------------------------------------
# One case
# ---------------------------------------------------------------------------
def _empty_row(case: dict) -> dict:
    """Return the default report row for one eligible case."""
    return {
        "case_id": case["case_id"],
        "dir": case.get("dir"),
        "defect_class": case.get("defect_class"),
        "cwe": case.get("cwe"),
        "fixture_id": None,
        "primitive": None,
        "plan_format": None,
        "plan_model": None,
        "input_sha256": {},
        "hash_binding": case.get("hash_binding"),
        "candidate_sha256": None,
        "edit_manifest_sha256": None,
        "observations": None,
        "verdict": None,
        "verdict_sha256": None,
        "criteria": None,
        "outcome": None,
        "rejected_reason": None,
        "stage": "pending",
        "ground_truth": {
            "source": None,
            "measurable": False,
            "conforms": False,
            "reason": "not_evaluated",
        },
        "cost": {"tokens": 0, "guest_exec_seconds": 0.0, "round_trips": 0, "verification_calls": 0},
        "evidence_dir": None,
        "errors": [],
    }


def run_case(case: dict, ctx: dict) -> dict:
    """Run the full offline chain for one eligible case and return its row."""
    row = _empty_row(case)
    case_out = ctx["out"] / "cases" / _safe_id(case["case_id"])
    if case_out.exists():
        shutil.rmtree(case_out)
    case_out.mkdir(parents=True, exist_ok=True)
    row["evidence_dir"] = _rel(case_out)
    prepared = prepare_case(case, ctx)
    row["fixture_id"] = prepared["fixture_id"]
    row["input_sha256"] = prepared["input_sha256"]
    row["hash_binding"] = prepared["hash_binding"]

    contract = prepared["contract"]
    manifest = prepared["manifest"]
    if contract.get("schema_version") != 2 or manifest.get("schema_version") != 2:
        row["stage"] = "scope"
        row["outcome"] = "unsupported"
        row["ground_truth"] = {
            "source": None,
            "measurable": False,
            "conforms": False,
            "reason": "case is outside the multi-class (schema-2) harness scope",
        }
        row["errors"].append(
            "contract/manifest schema_version != 2; legacy fixtures are out of scope for this "
            "multi-class harness and are single-listed as unsupported, never as failures"
        )
        return row

    analysis_dir = case_out / "analysis"
    analysis_proc = run_host(
        [
            ctx["python"],
            "-m",
            "pipeline.analyze",
            "--fixture-dir",
            prepared["fixture"],
            "--out-dir",
            analysis_dir,
        ],
        allow=None,
    )
    if analysis_proc.returncode != 0 or not (analysis_dir / "finding.json").is_file():
        row["stage"] = "analysis"
        row["outcome"] = "rejected"
        row["rejected_reason"] = "compile"
        row["errors"].append(
            "pipeline.analyze failed (exit "
            + str(analysis_proc.returncode)
            + "): "
            + _tail(analysis_proc.stderr or analysis_proc.stdout)
        )
        return row

    try:
        plan = build_offline_plan(prepared, analysis_dir, case_out)
    except CorpusCaseError as exc:
        row["stage"] = "plan"
        row["outcome"] = "rejected"
        row["rejected_reason"] = "compile"
        row["errors"].append(str(exc))
        return row
    except Exception as exc:  # noqa: BLE001 - a plan builder failure is a compile reject
        row["stage"] = "plan"
        row["outcome"] = "rejected"
        row["rejected_reason"] = "compile"
        row["errors"].append("plan build failed: " + type(exc).__name__ + ": " + str(exc))
        return row
    row["primitive"] = plan["primitive"]
    row["plan_format"] = plan["plan_format"]
    row["plan_model"] = plan["plan_model"]

    artifacts = case_out / "artifacts"
    apply_command = [
        ctx["python"],
        "-m",
        "pipeline.repair.apply_plan",
        "--fixture-dir",
        prepared["fixture"],
        "--plan",
        plan["plan_path"],
        "--out-dir",
        artifacts,
        "--now",
        ctx["now"],
    ]
    if plan["finding_v3_path"] is not None:
        apply_command.extend(["--finding", plan["finding_v3_path"]])
    row["cost"]["round_trips"] = 1
    apply_proc = run_host(apply_command, allow=None)
    candidate = artifacts / "candidate.elf"
    edit_manifest = artifacts / "edit-manifest.json"
    if apply_proc.returncode != 0 or not candidate.is_file() or not edit_manifest.is_file():
        row["stage"] = "apply"
        row["outcome"] = "rejected"
        row["rejected_reason"] = "compile"
        row["errors"].append(
            "apply_plan failed (exit "
            + str(apply_proc.returncode)
            + "): "
            + _tail(apply_proc.stderr or apply_proc.stdout)
        )
        return row
    row["candidate_sha256"] = sha256_file(candidate)
    row["edit_manifest_sha256"] = sha256_file(edit_manifest)
    prepared["candidate_sha256"] = row["candidate_sha256"]

    observations: dict | None = None
    if ctx["skip_guest"]:
        row["ground_truth"] = {
            "source": None,
            "measurable": False,
            "conforms": False,
            "reason": "static-only run: the guest was skipped, so no dynamic ground truth exists",
        }
    else:
        try:
            observations = run_guest_case(prepared, candidate, ctx, case_out)
            validate_observations(prepared, observations)
        except GuestError as exc:
            row["stage"] = "guest"
            row["outcome"] = "error"
            row["errors"].append(str(exc))
            row["ground_truth"] = {
                "source": None,
                "measurable": False,
                "conforms": False,
                "reason": "guest execution failed",
            }
            return row
        original_duration = sum(
            row.get("duration_ms") or 0 for row in observations["original"].get("cases", [])
        )
        candidate_duration = sum(
            row.get("duration_ms") or 0 for row in observations["candidate"].get("cases", [])
        )
        row["observations"] = {
            "original_sha256": sha256_file(observations["original_path"]),
            "candidate_sha256": sha256_file(observations["candidate_path"]),
            "guest_original_sha256": observations["original"].get("binary", {}).get("sha256"),
            "guest_wall_seconds": observations["wall_seconds"],
            "original_duration_ms": original_duration,
            "candidate_duration_ms": candidate_duration,
        }
        row["cost"]["guest_exec_seconds"] = round(
            (original_duration + candidate_duration) / 1000.0, 3
        )
        row["ground_truth"] = evaluate_ground_truth(
            prepared["cases"], observations["original"], observations["candidate"]
        )

    try:
        run_verdict(prepared, row, observations, ctx, case_out)
    except HarnessError as exc:
        row["stage"] = "verify"
        row["outcome"] = "error"
        row["errors"].append(str(exc))
    return row


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------
def _precision_definition() -> str:
    return "verified AND ground_truth_conforms / verified AND ground_truth_measurable"


def build_metrics(rows: list[dict], *, skip_guest: bool) -> dict:
    """Aggregate the frozen four metrics from the per-case rows."""
    total = len(rows)
    counts = {name: 0 for name in OUTCOMES}
    for row in rows:
        if row.get("outcome") in counts:
            counts[row["outcome"]] += 1
    repair_rate = _fraction(counts["verified"], total)
    supported_denominator = total - counts["unsupported"] - counts["error"]
    repair_rate_supported = _fraction(counts["verified"], supported_denominator)
    unsupported_rate = _fraction(counts["unsupported"], total)

    verified = [row for row in rows if row.get("outcome") == "verified"]
    measurable = [
        row for row in verified if (row.get("ground_truth") or {}).get("measurable") is True
    ]
    conforming = [
        row for row in measurable if (row.get("ground_truth") or {}).get("conforms") is True
    ]
    gt_available = any(
        (row.get("ground_truth") or {}).get("source") == "frozen_case_set" for row in rows
    )
    if skip_guest:
        precision: dict[str, Any] = {
            "value": None,
            "numerator": 0,
            "denominator": 0,
            "measurable": False,
            "reason": "no_guest_observations",
        }
    elif not gt_available:
        precision = {
            "value": None,
            "numerator": 0,
            "denominator": 0,
            "measurable": False,
            "reason": "no_ground_truth",
        }
    elif not verified:
        precision = {
            "value": None,
            "numerator": 0,
            "denominator": 0,
            "measurable": False,
            "reason": "no_verified_cases",
        }
    elif not measurable:
        precision = {
            "value": None,
            "numerator": 0,
            "denominator": 0,
            "measurable": False,
            "reason": "ground_truth_not_measurable",
        }
    else:
        precision = _fraction(len(conforming), len(measurable))
        precision["measurable"] = True
        precision["reason"] = None
    precision["definition"] = _precision_definition()

    tokens_total = sum(int(row["cost"].get("tokens", 0)) for row in rows)
    guest_seconds_total = round(
        sum(float(row["cost"].get("guest_exec_seconds", 0.0)) for row in rows), 3
    )
    round_trips_total = sum(int(row["cost"].get("round_trips", 0)) for row in rows)
    verification_calls_total = sum(int(row["cost"].get("verification_calls", 0)) for row in rows)
    cost = {
        "per_case": "tokens + guest_exec_seconds + round_trips",
        "mean_over": "eligible cases",
        "tokens_total": tokens_total,
        "provider_calls": 0,
        "guest_exec_seconds_total": guest_seconds_total,
        "guest_exec_seconds_mean_per_case": round(guest_seconds_total / total, 3)
        if total
        else None,
        "round_trips_total": round_trips_total,
        "round_trips_mean_per_case": round(round_trips_total / total, 3) if total else None,
        "verification_calls_total": verification_calls_total,
        "cost_per_case": (
            round((tokens_total + guest_seconds_total + round_trips_total) / total, 3)
            if total
            else None
        ),
    }
    verdict_distribution = {word: 0 for word in VERDICT_WORDS}
    verdict_distribution["no_verdict"] = 0
    rejected_classification = {category: 0 for category in REJECTED_CATEGORIES}
    for row in rows:
        word = row.get("verdict")
        if word in verdict_distribution:
            verdict_distribution[word] += 1
        else:
            verdict_distribution["no_verdict"] += 1
        if (
            row.get("outcome") == "rejected"
            and row.get("rejected_reason") in rejected_classification
        ):
            rejected_classification[row["rejected_reason"]] += 1
    return {
        "total": total,
        "eligible": total,
        "outcomes": counts,
        "repair_rate": {
            "definition": "verified / total (unsupported and error stay in the denominator)",
            **repair_rate,
        },
        "repair_rate_supported": {
            "definition": "verified / (total - unsupported - error); diagnostic only",
            **repair_rate_supported,
        },
        "unsupported_rate": {
            "definition": "unsupported / total; single-listed, never a failure",
            **unsupported_rate,
        },
        "precision": precision,
        "cost": cost,
        "verdict_distribution": verdict_distribution,
        "rejected_classification": rejected_classification,
    }


def collect_disagreements(rows: list[dict]) -> dict:
    """List verifier/ground-truth disagreements (a protocol defect signal)."""
    verified_but_rejected = [
        row["case_id"]
        for row in rows
        if row.get("outcome") == "verified"
        and (row.get("ground_truth") or {}).get("measurable") is True
        and (row.get("ground_truth") or {}).get("conforms") is not True
    ]
    failed_but_conforming = [
        row["case_id"]
        for row in rows
        if row.get("outcome") in ("rejected", "unverified", "error")
        and (row.get("ground_truth") or {}).get("measurable") is True
        and (row.get("ground_truth") or {}).get("conforms") is True
    ]
    return {
        "verified_but_ground_truth_rejects": verified_but_rejected,
        "not_verified_but_ground_truth_conforms": failed_but_conforming,
    }


# ---------------------------------------------------------------------------
# Report writers
# ---------------------------------------------------------------------------
def write_summary_md(summary: dict, out: Path) -> str:
    """Render the human-readable summary and return it as text."""
    metrics = summary["metrics"]
    run = summary["run"]
    lines: list[str] = []
    lines.append("# A-line benchmark sweep")
    lines.append("")
    lines.append(
        "Protocol v"
        + str(summary["protocol"]["version"])
        + " (frozen) - "
        + str(summary["protocol"]["metrics_doc"])
    )
    lines.append("")
    lines.append("| run field | value |")
    lines.append("|---|---|")
    lines.append("| mode | " + str(run["corpus"]["mode"]) + " |")
    lines.append("| corpus root | " + str(run["corpus"]["root"]) + " |")
    lines.append("| corpus name | " + str(run["corpus"].get("corpus_name")) + " |")
    lines.append("| manifest | " + str(run["corpus"].get("manifest")) + " |")
    lines.append("| manifest sha256 | " + str(run["corpus"].get("manifest_sha256")) + " |")
    lines.append("| as_of (pinned) | " + str(run["as_of"]) + " |")
    lines.append("| git commit | " + str(run.get("git_commit")) + " |")
    lines.append("| guest | " + str(run["guest"].get("info")) + " |")
    lines.append(
        "| offline template (no provider, tokens=0) | " + str(run.get("offline_template")) + " |"
    )
    lines.append("")
    lines.append("## Frozen metrics")
    lines.append("")
    lines.append("| metric | value | numerator / denominator |")
    lines.append("|---|---|---|")

    def metric_row(label: str, payload: dict) -> None:
        value = payload.get("value")
        rendered = "null (" + str(payload.get("reason")) + ")" if value is None else str(value)
        lines.append(
            "| "
            + label
            + " | "
            + rendered
            + " | "
            + str(payload.get("numerator"))
            + " / "
            + str(payload.get("denominator"))
            + " |"
        )

    metric_row("repair_rate", metrics["repair_rate"])
    metric_row("unsupported_rate", metrics["unsupported_rate"])
    metric_row("precision", metrics["precision"])
    lines.append(
        "| cost_per_case | "
        + str(metrics["cost"]["cost_per_case"])
        + " | tokens=0, guest_exec_seconds="
        + str(metrics["cost"]["guest_exec_seconds_total"])
        + "s, round_trips="
        + str(metrics["cost"]["round_trips_total"])
        + " |"
    )
    lines.append("")
    lines.append(
        "Secondary (diagnostic only, never substituted): repair_rate_supported = "
        + str(metrics["repair_rate_supported"]["value"])
        + " ("
        + str(metrics["repair_rate_supported"]["numerator"])
        + "/"
        + str(metrics["repair_rate_supported"]["denominator"])
        + ")."
    )
    lines.append("")
    lines.append("## Verdict distribution")
    lines.append("")
    lines.append("| verdict | count |")
    lines.append("|---|---|")
    for word, count in metrics["verdict_distribution"].items():
        lines.append("| " + word + " | " + str(count) + " |")
    lines.append("")
    lines.append("## Rejected classification (only outcome 'rejected')")
    lines.append("")
    lines.append("| category | count |")
    lines.append("|---|---|")
    for category, count in metrics["rejected_classification"].items():
        lines.append("| " + category + " | " + str(count) + " |")
    lines.append("")
    unsupported = [
        case["case_id"] for case in summary["cases"] if case.get("outcome") == "unsupported"
    ]
    lines.append(
        "Unsupported (single-listed, never a failure): "
        + str(metrics["outcomes"]["unsupported"])
        + (" (" + ", ".join(unsupported) + ")" if unsupported else "")
    )
    lines.append("")
    errors = [case["case_id"] for case in summary["cases"] if case.get("outcome") == "error"]
    if errors:
        lines.append("Errors (reported separately, never a fix): " + ", ".join(errors))
        lines.append("")
    lines.append("## Per-case results")
    lines.append("")
    header = (
        "| case | class | cwe | primitive | outcome | verdict | verdict_sha256 "
        "| candidate_sha256 | ground truth | guest s | round trips |"
    )
    lines.append(header)
    lines.append("|" + "---|" * 11)
    for case in summary["cases"]:
        gt = case.get("ground_truth") or {}
        gt_text = (
            ("measurable, conforms" if gt.get("conforms") else "measurable, does NOT conform")
            if gt.get("measurable")
            else "not measurable"
        )
        lines.append(
            "| "
            + case["case_id"]
            + " | "
            + str(case.get("defect_class"))
            + " | "
            + str(case.get("cwe"))
            + " | "
            + str(case.get("primitive"))
            + " | "
            + str(case.get("outcome"))
            + " | "
            + str(case.get("verdict"))
            + " | "
            + str(case.get("verdict_sha256"))
            + " | "
            + str(case.get("candidate_sha256"))
            + " | "
            + gt_text
            + " | "
            + str(case["cost"].get("guest_exec_seconds"))
            + " | "
            + str(case["cost"].get("round_trips"))
            + " |"
        )
    lines.append("")
    if summary.get("corpus_errors"):
        lines.append("## Corpus errors (excluded from metrics, never silently dropped)")
        lines.append("")
        for error in summary["corpus_errors"]:
            lines.append("- " + str(error.get("case_id")) + ": " + str(error.get("error")))
        lines.append("")
    disagreements = summary.get("disagreements") or {}
    lines.append("## Ground-truth disagreements")
    lines.append("")
    lines.append(
        "- verified but ground truth rejects: "
        + str(disagreements.get("verified_but_ground_truth_rejects") or [])
    )
    lines.append(
        "- not verified but ground truth conforms: "
        + str(disagreements.get("not_verified_but_ground_truth_conforms") or [])
    )
    lines.append("")
    lines.append("## Reproducibility")
    lines.append("")
    lines.append(
        "- Verdicts were produced with pinned --now "
        + str(run["as_of"])
        + "; verdict_sha256 excludes produced_at and is deterministic for the same inputs."
    )
    lines.append(
        "- Each row binds input files by SHA-256, the candidate by candidate_sha256, the "
        "edit manifest by edit_manifest_sha256 and the verdict by verdict_sha256."
    )
    lines.append(
        "- Guest observation file hashes are execution-specific (started_at, duration_ms); "
        "they are evidence, not reproducible bytes. verdict_sha256 does not depend on them."
    )
    lines.append("- No ELF was executed on the macOS host; execution was guest-only.")
    lines.append("")
    lines.append("## Limitations")
    lines.append("")
    for limitation in summary.get("limitations", []):
        lines.append("- " + limitation)
    lines.append("")
    lines.append(
        "Generated by scripts/benchmark_sweep.py (sha256 " + str(run["harness"]["sha256"]) + ")."
    )
    lines.append("")
    text = "\n".join(lines)
    (out / "summary.md").write_text(text, encoding="utf-8")
    return text


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    """Return the CLI parser."""
    parser = argparse.ArgumentParser(
        description="A-line benchmark sweep harness with the frozen metrics protocol (#123)",
    )
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS, help="corpus root directory")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="report directory")
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="corpus manifest (default: <corpus>/manifest.json when present)",
    )
    parser.add_argument("--cases", default=None, help="comma-separated case ids to run")
    parser.add_argument("--limit", type=int, default=None, help="run at most N cases")
    parser.add_argument(
        "--skip-guest",
        action="store_true",
        help="static-only run: do not execute anything in the guest (verdicts become unverified)",
    )
    parser.add_argument("--limactl", default="limactl", help="limactl executable (host)")
    parser.add_argument("--vm", default="binaryrepair", help="Lima guest name")
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help=(
            "per-case timeout inside the guest (s); the qemu-x86_64 guest can take "
            "~1-2s to deliver SIGSEGV for a crashing original, so 10s keeps the "
            "measurement robust under concurrent guest load"
        ),
    )
    parser.add_argument(
        "--guest-timeout",
        type=float,
        default=300.0,
        help="timeout for one limactl shell guest round (s)",
    )
    parser.add_argument(
        "--now", default=DEFAULT_NOW, help="pinned produced_at timestamp for verdicts"
    )
    parser.add_argument(
        "--python", default=sys.executable, help="host python used for the pipeline CLIs"
    )
    parser.add_argument("--keep-work", action="store_true", help="keep the staged _work directory")
    return parser


def _git_commit() -> str | None:
    """Return the current commit id (read-only git call) for reproducibility."""
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.strip() or None


def main(argv: list[str] | None = None) -> int:
    """Run the sweep and write summary.json + summary.md."""
    parser = build_parser()
    args = parser.parse_args(argv)
    started = time.monotonic()
    ctx: dict = {
        "python": args.python,
        "now": args.now,
        "out": args.out.resolve(),
        "skip_guest": bool(args.skip_guest),
        "limactl": args.limactl,
        "vm": args.vm,
        "timeout": args.timeout,
        "guest_timeout": args.guest_timeout,
    }
    try:
        corpus = args.corpus.resolve()
        if not corpus.is_dir():
            raise HarnessError("corpus is not a directory: " + str(corpus))
        if ctx["out"] == corpus or ctx["out"] == ROOT:
            raise HarnessError("--out must not be the corpus root or the repository root")
        manifest = args.manifest.resolve() if args.manifest else (corpus / "manifest.json")
        mode, cases, corpus_info = load_corpus(corpus, manifest)
        selected = select_cases(cases, args.cases, args.limit)
        ctx["out"].mkdir(parents=True, exist_ok=True)
        for stale in (ctx["out"] / "_work", ctx["out"] / "cases"):
            if stale.exists():
                shutil.rmtree(stale)

        guest_info = None
        if not ctx["skip_guest"]:
            print("[benchmark_sweep] guest preflight on " + args.vm, file=sys.stderr, flush=True)
            guest_info = guest_preflight(ctx)

        rows: list[dict] = []
        corpus_errors: list[dict] = []
        for index, case in enumerate(selected, start=1):
            print(
                "[benchmark_sweep] "
                + str(index)
                + "/"
                + str(len(selected))
                + " "
                + case["case_id"],
                file=sys.stderr,
                flush=True,
            )
            try:
                rows.append(run_case(case, ctx))
            except CorpusCaseError as exc:
                corpus_errors.append(
                    {"case_id": case["case_id"], "dir": case.get("dir"), "error": str(exc)}
                )
            except HarnessError as exc:
                raise HarnessError(case["case_id"] + ": " + str(exc)) from exc

        rows.sort(key=lambda row: row["case_id"])
        metrics = build_metrics(rows, skip_guest=ctx["skip_guest"])
        elapsed = round(time.monotonic() - started, 3)
        limitations = [
            "Scope: the controlled A-line corpus only. No conclusion about B-line "
            "(Juliet / real CVE) or real-world binaries follows from these numbers.",
            "Repair candidates are deterministic offline templates (FixPlanV2 / "
            "human-authored FixPlanV3 guard), not LLM output: provider_calls = 0, "
            "tokens = 0. A live-LLM path is not part of protocol v1.",
            "verified_against_stated_criteria is scoped to each fixture's frozen "
            "contract and case set; it is not a proof of whole-program correctness "
            "or security.",
            "V4 is a static per-primitive certificate over declared stub bytes; a "
            "static pass alone is never a dynamic repair proof.",
            "unsupported cases are single-listed and are never counted as failures; "
            "they do remain in the strict repair-rate denominator.",
            "precision is measurable only where the frozen case expectations validate "
            "the original; otherwise it is reported as null, never estimated.",
            "Guest observations are environment-bound (started_at, duration_ms); only "
            "behavioral fields enter the verdict, so verdict_sha256 is reproducible "
            "while measured durations are not.",
            "No ELF is executed on the macOS host; execution happens only inside the Lima guest.",
        ]
        if ctx["skip_guest"]:
            limitations.append(
                "STATIC-ONLY RUN: the guest was skipped, so no dynamic evidence exists "
                "and repair rates are NOT repair claims."
            )
        summary = {
            "schema_version": 1,
            "protocol": {
                "version": 1,
                "metrics_doc": _rel(METRICS_DOC),
                "metrics_doc_sha256": sha256_file(METRICS_DOC) if METRICS_DOC.is_file() else None,
                "manifest_schema": _rel(MANIFEST_SCHEMA),
                "manifest_schema_sha256": (
                    sha256_file(MANIFEST_SCHEMA) if MANIFEST_SCHEMA.is_file() else None
                ),
            },
            "run": {
                "corpus": {"root": _rel(corpus), "mode": mode, **corpus_info},
                "as_of": args.now,
                "git_commit": _git_commit(),
                "harness": {
                    "path": _rel(Path(__file__).resolve()),
                    "sha256": sha256_file(Path(__file__).resolve()),
                    "python": sys.version.split()[0],
                },
                "guest": {
                    "required": not ctx["skip_guest"],
                    "limactl": args.limactl,
                    "vm": args.vm,
                    "per_case_timeout_s": args.timeout,
                    "info": guest_info,
                },
                "filters": {"cases": args.cases, "limit": args.limit},
                "offline_template": {
                    "provider_calls": 0,
                    "tokens": 0,
                    "plan_sources": ["deterministic-template", "human-authored-template"],
                },
                "host_wall_seconds": elapsed,
                "requested_cases": len(selected),
            },
            "metrics": metrics,
            "verdict_distribution": metrics["verdict_distribution"],
            "rejected_classification": metrics["rejected_classification"],
            "disagreements": collect_disagreements(rows),
            "cases": rows,
            "corpus_errors": sorted(corpus_errors, key=lambda item: str(item.get("case_id"))),
            "limitations": limitations,
        }
    except HarnessError as exc:
        print(json.dumps({"status": "error", "error": str(exc)}, indent=2), file=sys.stderr)
        return 2

    summary_path = ctx["out"] / "summary.json"
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    write_summary_md(summary, ctx["out"])
    if not ctx["skip_guest"] and not args.keep_work:
        work = ctx["out"] / "_work"
        if work.exists():
            shutil.rmtree(work)
    print(
        json.dumps(
            {
                "status": "ok",
                "mode": summary["run"]["corpus"]["mode"],
                "cases": len(summary["cases"]),
                "corpus_errors": len(summary["corpus_errors"]),
                "metrics": {
                    "repair_rate": summary["metrics"]["repair_rate"]["value"],
                    "unsupported_rate": summary["metrics"]["unsupported_rate"]["value"],
                    "precision": summary["metrics"]["precision"]["value"],
                    "cost_per_case": summary["metrics"]["cost"]["cost_per_case"],
                },
                "summary_json": _rel(summary_path),
                "summary_md": _rel(ctx["out"] / "summary.md"),
            },
            sort_keys=True,
        )
    )
    return 0 if summary["cases"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
