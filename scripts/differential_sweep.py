#!/usr/bin/env python3
"""Valid-domain differential sweep: original vs candidate on bounded valid inputs.

Issue #121 (P1). For one fixture this script samples a **bounded valid input
domain declared by the contract**, runs the original ELF and a candidate ELF on
every sampled input **inside the Lima guest**, and requires the observed
behaviour to be byte-identical:

* compared fields: exit_code, signal, stdout, stderr, timed_out;
* one differing field on one sampled input -> outcome "rejected" with a recorded
  diff; full equality -> outcome "verified" (behaviour-consistent);
* durations, started_at and environment are observations, not part of the
  comparison and not part of the reproducible result hash;
* the original and candidate necessarily run from different absolute guest
  paths, so occurrences of those two executable paths in stdout/stderr are
  replaced by the same `<ELF>` token before comparison (recorded per case in
  `normalised_fields`); no other stream byte is normalised.

Domain construction (deterministic, no randomness):

1. every frozen `kind=valid` case from `cases/cases.json` (the contract's own
   declared valid examples);
2. boundary enumeration derived from the contract's declared limits
   (`stated_criteria.parameters.max_valid_input_bytes`, top-level
   `max_valid_input_bytes` for ContractV1) - lengths 0, 1, 2, max-1, max,
   printable-ASCII payloads with the contract's `forbidden_byte` excluded;
   generated inputs keep the frozen valid cases' argv shape (e.g. the
   `argc == 2` usage shape of a stdin-driven fixture);
3. optionally, AI-generated valid inputs through an injected writer:
   `--valid-writer path/to/module.py` where the module defines
   `generate(contract, cases_doc) -> list[dict]` returning inputs with
   `argv`/`stdin`; the writer source is hashed and recorded (the writer is
   never trusted blindly, and it is optional). The default is boundary
   enumeration only.

The host never executes an ELF. The worktree may live outside the guest-visible
mount, so the fixture copy and candidate are staged under
`~/.differential-stage/` (read-only inside the guest) and copied to guest-local
storage before execution.

Usage:
    V scripts/differential_sweep.py --fixture fixtures/heap-overflow-01 \
        --candidate var/demo-multiclass/heap-overflow-01/artifacts/candidate.elf \
        --out var/differential/heap-overflow-01/report.json

    # domain preview only (no guest; useful for review/CI unit tests)
    V scripts/differential_sweep.py --fixture fixtures/heap-overflow-01 \
        --candidate /dev/null --domain-only

Exit codes: 0 behaviour-consistent (verified), 1 rejected with diff, 2 error.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import importlib.util
import json
import re
import shlex
import shutil
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUEST_RUNNER = ROOT / "guest" / "run_cases.py"
DEFAULT_STAGE_ROOT = Path.home() / ".differential-stage"
DEFAULT_TIMEOUT = 10.0
DEFAULT_MAX_INPUTS = 64
DEFAULT_NOW = "2026-12-13T00:00:00Z"
COMPARED_FIELDS = ("exit_code", "signal", "stdout_b64", "stderr_b64", "timed_out")
MARK_ORIG = "===DIFF_ORIGINAL_B64==="
MARK_CAND = "===DIFF_CANDIDATE_B64==="
PRINTABLE = tuple(chr(code) for code in range(32, 127))


class DifferentialError(RuntimeError):
    """The sweep cannot produce an honest result (infrastructure/input error)."""


class WriterError(DifferentialError):
    """The injected valid-input writer is unusable."""


# ---------------------------------------------------------------------------
# Deterministic helpers
# ---------------------------------------------------------------------------
def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(Path(path).read_bytes())


def load_json(path: Path) -> object:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise DifferentialError("cannot read " + str(path) + ": " + str(exc)) from exc
    except json.JSONDecodeError as exc:
        raise DifferentialError("invalid JSON in " + str(path) + ": " + str(exc)) from exc


def write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + chr(10), encoding="utf-8")


def canonical_sha256(document: object) -> str:
    payload = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return sha256_bytes(payload.encode("utf-8"))


def _sha_b64(value: str) -> str:
    try:
        return sha256_bytes(base64.b64decode(value.encode("ascii"), validate=True))
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise DifferentialError("observation field is not valid base64: " + str(exc)) from exc


def _safe_id(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._-")
    return cleaned or ("case-" + sha256_bytes(value.encode())[:12])


# ---------------------------------------------------------------------------
# Declared valid domain
# ---------------------------------------------------------------------------
def declared_parameters(contract: dict) -> dict:
    """Return the contract's declared parameter mapping (ContractV1 or V2 shape)."""
    criteria = contract.get("stated_criteria")
    if not isinstance(criteria, dict):
        raise DifferentialError("contract has no stated_criteria object")
    parameters = criteria.get("parameters")
    if isinstance(parameters, dict):
        return dict(parameters)
    flat = {key: value for key, value in criteria.items() if isinstance(value, (int, str, bool))}
    return flat


def declared_max_valid_length(contract: dict) -> int | None:
    """Return the declared inclusive maximum valid input length, when stated."""
    parameters = declared_parameters(contract)
    for key in ("max_valid_input_bytes", "max_valid_input_length", "max_valid_length"):
        value = parameters.get(key)
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            return value
    return None


def declared_forbidden_byte(contract: dict) -> int | None:
    parameters = declared_parameters(contract)
    value = parameters.get("forbidden_byte")
    if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 255:
        return value
    return None


def _valid_domain_text(contract: dict) -> str:
    criteria = contract.get("stated_criteria")
    if isinstance(criteria, dict) and isinstance(criteria.get("valid_domain"), str):
        return criteria["valid_domain"]
    return ""


def infer_channel(contract: dict, valid_cases: list[dict]) -> str:
    """Infer the input channel from the contract prose and the frozen valid cases."""
    text = _valid_domain_text(contract).lower()
    argv_hits = sum(1 for case in valid_cases if case.get("argv"))
    stdin_hits = sum(1 for case in valid_cases if case.get("stdin"))
    if "stdin" in text:
        return "stdin"
    if "argv" in text or "argument" in text:
        return "argv"
    if stdin_hits and not argv_hits:
        return "stdin"
    if argv_hits and not stdin_hits:
        return "argv"
    if stdin_hits and argv_hits:
        return "stdin" if "stdin" in text else "argv"
    return "argv"


def boundary_lengths(max_len: int | None, seed_lengths: list[int]) -> list[int]:
    """Return the deterministic boundary length set for a bounded valid domain."""
    if max_len is None:
        candidates = {0, 1, 2, 8, 31}
        if seed_lengths:
            top = max(seed_lengths)
            candidates.update({max(0, top - 1), top})
        return sorted(candidates)
    candidates = {0, 1, 2}
    if max_len >= 1:
        candidates.add(1)
    candidates.add(max(0, max_len - 1))
    candidates.add(max_len)
    return sorted(length for length in candidates if 0 <= length <= max_len)


def _payload(length: int, contract: dict) -> str:
    forbidden = declared_forbidden_byte(contract)
    alphabet = [char for char in PRINTABLE if ord(char) != forbidden]
    if not alphabet:
        raise DifferentialError("declared forbidden_byte leaves no printable valid payload")
    return "".join(alphabet[(index * 11 + 5) % len(alphabet)] for index in range(length))


def _seed_lengths(valid_cases: list[dict]) -> list[int]:
    lengths = []
    for case in valid_cases:
        argv = case.get("argv") or []
        stdin = case.get("stdin") or ""
        lengths.append(len(argv[0]) if argv else len(stdin))
    return lengths


def load_valid_cases(fixture: Path, cases_path: Path | None) -> tuple[dict, list[dict]]:
    path = cases_path or (fixture / "cases" / "cases.json")
    document = load_json(path)
    if not isinstance(document, dict) or not isinstance(document.get("cases"), list):
        raise DifferentialError("cases document is not a case set: " + str(path))
    valid = [case for case in document["cases"] if case.get("kind") == "valid"]
    if not valid:
        raise DifferentialError("case set declares no valid cases: " + str(path))
    return document, valid


def load_contract(fixture: Path, contract_path: Path | None) -> tuple[dict, Path]:
    path = contract_path or (fixture / "contract.json")
    document = load_json(path)
    if not isinstance(document, dict):
        raise DifferentialError("contract is not a JSON object: " + str(path))
    return document, path


def load_writer(writer_path: Path) -> tuple[object, dict]:
    """Load an optional injected valid-input writer and bind its bytes."""
    if not writer_path.is_file():
        raise WriterError("valid-input writer not found: " + str(writer_path))
    source = writer_path.read_bytes()
    spec = importlib.util.spec_from_file_location("differential_valid_writer", writer_path)
    if spec is None or spec.loader is None:
        raise WriterError("cannot import valid-input writer: " + str(writer_path))
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:  # noqa: BLE001 - a writer failure is an input error
        raise WriterError(
            "valid-input writer failed to load: " + type(exc).__name__ + ": " + str(exc)
        ) from exc
    generate = getattr(module, "generate", None)
    if not callable(generate):
        raise WriterError("valid-input writer has no callable generate(contract, cases_doc)")
    return generate, {
        "path": str(writer_path),
        "sha256": sha256_bytes(source),
        "contract": "generate(contract, cases_doc) -> list[{argv, stdin}]",
    }


def _normalise_input(raw: object, index: int, source: str) -> dict:
    if not isinstance(raw, dict):
        raise DifferentialError(source + " input " + str(index) + " is not an object")
    argv = raw.get("argv") or []
    stdin = raw.get("stdin") or ""
    if not isinstance(argv, list) or not all(isinstance(item, str) for item in argv):
        raise DifferentialError(source + " input " + str(index) + " argv must be a string list")
    if not isinstance(stdin, str):
        raise DifferentialError(source + " input " + str(index) + " stdin must be a string")
    input_id = raw.get("id") or (source + "-" + str(index))
    if not isinstance(input_id, str) or not input_id:
        raise DifferentialError(source + " input " + str(index) + " id must be a non-empty string")
    return {"id": input_id, "argv": list(argv), "stdin": stdin, "source": source}


def build_domain(
    contract: dict,
    fixture: Path,
    *,
    cases_doc: dict,
    valid_cases: list[dict],
    writer_path: Path | None = None,
    max_inputs: int = DEFAULT_MAX_INPUTS,
) -> dict:
    """Build the deterministic bounded valid input domain declared by the contract."""
    if max_inputs <= 0:
        raise DifferentialError("--max-inputs must be a positive integer")
    max_len = declared_max_valid_length(contract)
    forbidden = declared_forbidden_byte(contract)
    channel = infer_channel(contract, valid_cases)
    seed_lengths = _seed_lengths(valid_cases)

    inputs: list[dict] = []
    seen: set[tuple[tuple[str, ...], str]] = set()

    def add(item: dict) -> None:
        key = (tuple(item["argv"]), item["stdin"])
        if key in seen or len(inputs) >= max_inputs:
            return
        seen.add(key)
        inputs.append(item)

    for case in valid_cases:
        add(
            _normalise_input(
                {
                    "id": "frozen-" + str(case.get("id")),
                    "argv": list(case.get("argv") or []),
                    "stdin": case.get("stdin") or "",
                },
                0,
                "frozen",
            )
        )

    # Generated inputs mirror the frozen valid cases' argv shape (e.g. a fixture
    # whose main() requires argc == 2 passes argv [""] even when the payload is
    # on stdin). This keeps the sampled inputs inside the contract's valid usage
    # instead of accidentally triggering a usage/error path.
    canonical_argv = list(valid_cases[0].get("argv") or [])
    canonical_stdin = valid_cases[0].get("stdin") or ""

    lengths = boundary_lengths(max_len, seed_lengths)
    for length in lengths:
        text = _payload(length, contract)
        if channel == "stdin":
            add(
                _normalise_input(
                    {
                        "id": "boundary-stdin-" + str(length),
                        "argv": list(canonical_argv),
                        "stdin": text,
                    },
                    0,
                    "boundary",
                )
            )
        else:
            add(
                _normalise_input(
                    {
                        "id": "boundary-argv-" + str(length),
                        "argv": [text],
                        "stdin": canonical_stdin,
                    },
                    0,
                    "boundary",
                )
            )

    writer: dict | None = None
    if writer_path is not None:
        generate, writer = load_writer(Path(writer_path))
        try:
            produced = generate(contract, cases_doc)
        except Exception as exc:  # noqa: BLE001 - a writer failure is an input error
            raise WriterError(
                "valid-input writer raised " + type(exc).__name__ + ": " + str(exc)
            ) from exc
        if not isinstance(produced, list):
            raise WriterError("valid-input writer must return a list of inputs")
        for index, raw in enumerate(produced):
            item = _normalise_input(raw, index, "writer")
            written_id = raw.get("id") if isinstance(raw, dict) else None
            item["id"] = "writer-" + str(written_id or index)
            add(item)

    input_payloads = [
        {"id": item["id"], "argv": item["argv"], "stdin": item["stdin"]} for item in inputs
    ]
    return {
        "declared": {
            "valid_domain": _valid_domain_text(contract),
            "max_valid_input_bytes": max_len,
            "forbidden_byte": forbidden,
            "channel": channel,
            "boundary_lengths": lengths,
            "canonical_argv": canonical_argv,
            "canonical_stdin_len": len(canonical_stdin),
        },
        "frozen_valid_case_ids": [str(case.get("id")) for case in valid_cases],
        "writer": writer,
        "max_inputs": max_inputs,
        "inputs": input_payloads,
        "inputs_sha256": canonical_sha256(input_payloads),
        "truncated": len(inputs) >= max_inputs,
    }


# ---------------------------------------------------------------------------
# Guest execution
# ---------------------------------------------------------------------------
def _run_host(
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
        raise DifferentialError("command not found: " + command[0] + " (" + str(exc) + ")") from exc
    except subprocess.TimeoutExpired as exc:
        raise DifferentialError("host command timed out: " + " ".join(command[:4])) from exc


def guest_preflight(limactl: str, vm: str) -> dict:
    script = chr(10).join(
        [
            "set -euo pipefail",
            "uname -s",
            "uname -m",
            "uname -r",
            "python3 -c 'import sys; print(sys.version.split()[0])'",
            "test -r "
            + shlex.quote(str(GUEST_RUNNER))
            + " && echo RUNNER_READABLE || echo RUNNER_NOT_VISIBLE",
        ]
    )
    proc = _run_host([limactl, "shell", vm, "--", "bash", "-lc", script], timeout=120.0)
    if proc.returncode != 0:
        raise DifferentialError("guest preflight failed: " + (proc.stderr or proc.stdout)[-600:])
    lines = [line for line in (proc.stdout or "").strip().splitlines() if line.strip()]
    if len(lines) < 5:
        raise DifferentialError(
            "guest preflight returned fewer than 5 probe lines: " + repr(proc.stdout[:600])
        )
    return {
        "uname_s": lines[0].strip(),
        "machine": lines[1].strip(),
        "kernel": lines[2].strip(),
        "python": lines[3].strip(),
        "runner_visible_at_worktree_path": lines[4].strip() == "RUNNER_READABLE",
        "vm": vm,
        "limactl": limactl,
    }


def _extract_b64(text: str, begin: str, end: str) -> bytes:
    start = text.find(begin)
    if start < 0:
        raise DifferentialError("guest output is missing marker " + begin)
    start += len(begin)
    stop = text.find(end, start)
    if stop < 0:
        raise DifferentialError("guest output is missing marker " + end)
    payload = "".join(text[start:stop].split())
    try:
        return base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise DifferentialError("invalid base64 guest payload: " + str(exc)) from exc


def stage_job(
    fixture: Path,
    candidate: Path,
    inputs: list[dict],
    stage_root: Path,
    run_id: str,
) -> Path:
    """Stage the fixture copy, synthetic valid-only case set and candidate for the guest."""
    job = stage_root / (run_id + "-" + _safe_id(fixture.name))
    if job.exists():
        shutil.rmtree(job)
    fixture_stage = job / "fixture"
    shutil.copytree(fixture, fixture_stage)
    synthetic = {"schema_version": 1, "fixture_id": fixture.name, "cases": []}
    for item in inputs:
        synthetic["cases"].append(
            {"id": item["id"], "kind": "valid", "argv": item["argv"], "stdin": item["stdin"]}
        )
    write_json(fixture_stage / "cases" / "cases.json", synthetic)
    job.mkdir(parents=True, exist_ok=True)
    shutil.copy2(candidate, job / "candidate.elf")
    shutil.copy2(GUEST_RUNNER, job / "guest_run_cases.py")
    write_json(job / "inputs.json", inputs)
    return job


def run_guest_differential(
    job: Path,
    *,
    limactl: str,
    vm: str,
    timeout: float,
    guest_timeout: float = 300.0,
) -> dict:
    """Run original then candidate on the staged valid inputs inside the guest."""
    guest_dir = "/tmp/bp-differential/" + _safe_id(job.name)
    script = chr(10).join(
        [
            "set -euo pipefail",
            "D=" + shlex.quote(guest_dir),
            "rm -rf " + shlex.quote(guest_dir),
            "mkdir -p " + shlex.quote(guest_dir) + "/orig " + shlex.quote(guest_dir) + "/cand",
            "cp -R "
            + shlex.quote(str(job / "fixture"))
            + "/. "
            + shlex.quote(guest_dir)
            + "/orig/",
            "cp -R "
            + shlex.quote(str(job / "fixture"))
            + "/. "
            + shlex.quote(guest_dir)
            + "/cand/",
            "cp "
            + shlex.quote(str(job / "candidate.elf"))
            + " "
            + shlex.quote(guest_dir)
            + "/cand/candidate.elf",
            "chmod +x "
            + shlex.quote(guest_dir)
            + "/orig/vuln.elf "
            + shlex.quote(guest_dir)
            + "/cand/vuln.elf "
            + shlex.quote(guest_dir)
            + "/cand/candidate.elf",
            "python3 "
            + shlex.quote(str(job / "guest_run_cases.py"))
            + " --fixture "
            + shlex.quote(guest_dir)
            + "/orig --out "
            + shlex.quote(guest_dir)
            + "/original.json --timeout "
            + str(timeout),
            "python3 "
            + shlex.quote(str(job / "guest_run_cases.py"))
            + " --fixture "
            + shlex.quote(guest_dir)
            + "/cand --elf "
            + shlex.quote(guest_dir)
            + "/cand/candidate.elf --out "
            + shlex.quote(guest_dir)
            + "/candidate.json --timeout "
            + str(timeout),
            "echo " + MARK_ORIG,
            "base64 -w0 " + shlex.quote(guest_dir) + "/original.json",
            "echo",
            "echo " + MARK_ORIG,
            "echo " + MARK_CAND,
            "base64 -w0 " + shlex.quote(guest_dir) + "/candidate.json",
            "echo",
            "echo " + MARK_CAND,
        ]
    )
    started = time.monotonic()
    proc = _run_host([limactl, "shell", vm, "--", "bash", "-lc", script], timeout=guest_timeout)
    wall = round(time.monotonic() - started, 3)
    if proc.returncode != 0:
        raise DifferentialError(
            "guest differential run failed: " + (proc.stderr or proc.stdout)[-1200:]
        )
    original = json.loads(_extract_b64(proc.stdout, MARK_ORIG, MARK_ORIG).decode("utf-8"))
    candidate = json.loads(_extract_b64(proc.stdout, MARK_CAND, MARK_CAND).decode("utf-8"))
    return {
        "original": original,
        "candidate": candidate,
        "wall_seconds": wall,
        "elf_paths": {
            "original": guest_dir + "/orig/vuln.elf",
            "candidate": guest_dir + "/cand/candidate.elf",
        },
    }


# ---------------------------------------------------------------------------
# Comparison and report
# ---------------------------------------------------------------------------
def _normalise_stream(value_b64: str, normalisations: list[tuple[str, str]]) -> tuple[bytes, bool]:
    """Decode one observed stream and replace known-volatile executable paths.

    The original and candidate necessarily live at different absolute paths, so
    a program that prints argv[0] (e.g. a usage line) would otherwise produce a
    spurious stream difference. Both executable paths are replaced by the same
    `<ELF>` token before comparison; the replacement is recorded per case.
    """
    try:
        data = base64.b64decode(value_b64.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise DifferentialError("observation stream is not valid base64: " + str(exc)) from exc
    changed = False
    for source, token in normalisations:
        source_bytes = source.encode("utf-8")
        token_bytes = token.encode("utf-8")
        if source_bytes in data:
            data = data.replace(source_bytes, token_bytes)
            changed = True
    return data, changed


def compare_observations(
    original: dict,
    candidate: dict,
    inputs: list[dict],
    *,
    normalisations: list[tuple[str, str]] | None = None,
) -> list[dict]:
    """Compare the two observation documents case by case (exact behaviour)."""
    rules = list(normalisations or [])
    original_map = {str(row.get("id")): row for row in original.get("cases", [])}
    candidate_map = {str(row.get("id")): row for row in candidate.get("cases", [])}
    comparisons: list[dict] = []
    for item in inputs:
        input_id = str(item["id"])
        left = original_map.get(input_id)
        right = candidate_map.get(input_id)
        fields: list[str] = []
        normalised_fields: list[str] = []
        original_view: dict = {}
        candidate_view: dict = {}
        if left is None or right is None:
            fields.append("missing_observation")
        else:
            original_view = {field: left.get(field) for field in COMPARED_FIELDS}
            candidate_view = {field: right.get(field) for field in COMPARED_FIELDS}
            for field in COMPARED_FIELDS:
                if field in ("stdout_b64", "stderr_b64"):
                    left_bytes, left_changed = _normalise_stream(str(left.get(field) or ""), rules)
                    right_bytes, right_changed = _normalise_stream(
                        str(right.get(field) or ""), rules
                    )
                    if left_changed or right_changed:
                        normalised_fields.append(field)
                    if left_bytes != right_bytes:
                        fields.append(field)
                elif left.get(field) != right.get(field):
                    fields.append(field)
            if left.get("argv_sha256") != right.get("argv_sha256"):
                fields.append("argv_sha256")
        comparisons.append(
            {
                "id": input_id,
                "argv": item["argv"],
                "stdin_sha256": sha256_bytes(item["stdin"].encode("utf-8")),
                "match": not fields,
                "diff_fields": fields,
                "normalised_fields": normalised_fields,
                "original": original_view,
                "candidate": candidate_view,
            }
        )
    return comparisons


def build_result(
    *,
    fixture: Path,
    contract: dict,
    contract_path: Path,
    cases_path: Path,
    candidate: Path,
    domain: dict,
    observations: dict,
    guest: dict,
    now: str,
) -> dict:
    elf_paths = observations.get("elf_paths") or {}
    normalisations: list[tuple[str, str]] = []
    path_normalised = False
    if isinstance(elf_paths, dict):
        for key in ("original", "candidate"):
            value = elf_paths.get(key)
            if isinstance(value, str) and value:
                normalisations.append((value, "<ELF>"))
                path_normalised = True
    comparisons = compare_observations(
        observations["original"],
        observations["candidate"],
        domain["inputs"],
        normalisations=normalisations,
    )
    diffs = [row for row in comparisons if not row["match"]]
    outcome = "rejected" if diffs else "verified"
    observation_original = {
        "binary_sha256": observations["original"].get("binary", {}).get("sha256"),
        "cases": len(observations["original"].get("cases", [])),
    }
    observation_candidate = {
        "binary_sha256": observations["candidate"].get("binary", {}).get("sha256"),
        "cases": len(observations["candidate"].get("cases", [])),
    }
    deterministic_core = {
        "schema_version": 1,
        "kind": "valid_domain_differential_v1",
        "fixture_id": fixture.name,
        "contract_sha256": sha256_file(contract_path),
        "cases_sha256": sha256_file(cases_path),
        "original_sha256": sha256_file(fixture / "vuln.elf"),
        "candidate_sha256": sha256_file(candidate),
        "declared_domain": domain["declared"],
        "inputs_sha256": domain["inputs_sha256"],
        "input_count": len(domain["inputs"]),
        "writer": domain["writer"],
        "outcome": outcome,
        "stream_normalisation": (
            "executable paths replaced by <ELF> before stream comparison"
            if path_normalised
            else "none"
        ),
        "comparisons": [
            {
                "id": row["id"],
                "match": row["match"],
                "diff_fields": row["diff_fields"],
                "normalised_fields": row["normalised_fields"],
            }
            for row in comparisons
        ],
    }
    result = {
        **deterministic_core,
        "produced_at": now,
        "produced_by": "scripts/differential_sweep.py",
        "harness_sha256": sha256_file(Path(__file__)),
        "guest": guest,
        "domain": domain,
        "observations": {
            "original": observation_original,
            "candidate": observation_candidate,
            "volatile": "durations, started_at and environment are measurements, not compared",
        },
        "comparisons": comparisons,
        "diffs": diffs,
        "limitations": [
            "Bounded sampling of the contract-declared valid domain; this is "
            "evidence of behaviour consistency on the sampled inputs, not a proof "
            "over the whole input space.",
            "Only the contract's frozen valid cases and its declared boundary "
            "lengths are sampled by default; non-UTF-8 binary payloads are out of "
            "scope for boundary enumeration (an injected writer may propose them).",
            "The compared fields are exit_code, signal, stdout, stderr and "
            "timed_out; durations and environment are observations only.",
            "The two binaries necessarily live at different absolute guest paths, "
            "so occurrences of those executable paths in stdout/stderr are replaced "
            "by the same <ELF> token before comparison (recorded per case in "
            "normalised_fields); no other stream byte is normalised.",
            "The host never executes an ELF; all executions happen inside the Lima guest.",
        ],
        "deterministic_sha256": canonical_sha256(deterministic_core),
    }
    return result


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Valid-domain differential sweep (issue #121)")
    parser.add_argument("--fixture", required=True, type=Path, help="fixture directory")
    parser.add_argument("--candidate", type=Path, default=None, help="candidate ELF to compare")
    parser.add_argument("--out", type=Path, default=None, help="report JSON path")
    parser.add_argument("--contract", type=Path, default=None)
    parser.add_argument("--cases", type=Path, default=None)
    parser.add_argument(
        "--valid-writer", type=Path, default=None, help="injected valid-input writer module"
    )
    parser.add_argument("--max-inputs", type=int, default=DEFAULT_MAX_INPUTS)
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    parser.add_argument("--guest-timeout", type=float, default=300.0)
    parser.add_argument("--limactl", default="limactl")
    parser.add_argument("--vm", default="binaryrepair")
    parser.add_argument("--now", default=DEFAULT_NOW)
    parser.add_argument("--stage-root", type=Path, default=DEFAULT_STAGE_ROOT)
    parser.add_argument("--run-id", default=None)
    parser.add_argument(
        "--domain-only", action="store_true", help="write the domain preview, run nothing"
    )
    parser.add_argument("--keep-stage", action="store_true", help="keep the host staging directory")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    fixture = args.fixture.resolve()
    try:
        if not fixture.is_dir():
            raise DifferentialError("fixture is not a directory: " + str(fixture))
        if not (fixture / "vuln.elf").is_file():
            raise DifferentialError("fixture has no vuln.elf: " + str(fixture))
        contract, contract_path = load_contract(fixture, args.contract)
        cases_doc, valid_cases = load_valid_cases(fixture, args.cases)
        cases_path = args.cases or (fixture / "cases" / "cases.json")
        domain = build_domain(
            contract,
            fixture,
            cases_doc=cases_doc,
            valid_cases=valid_cases,
            writer_path=args.valid_writer,
            max_inputs=args.max_inputs,
        )
        out = args.out or (
            ROOT
            / "var"
            / "differential"
            / fixture.name
            / ("domain.json" if args.domain_only else "report.json")
        )
        if args.domain_only:
            write_json(
                out,
                {
                    "schema_version": 1,
                    "kind": "valid_domain_preview_v1",
                    "fixture_id": fixture.name,
                    "contract": str(contract_path),
                    "contract_sha256": sha256_file(contract_path),
                    "cases_sha256": sha256_file(cases_path),
                    "domain": domain,
                    "produced_at": args.now,
                },
            )
            print(
                json.dumps(
                    {
                        "status": "ok",
                        "mode": "domain-only",
                        "inputs": len(domain["inputs"]),
                        "out": str(out),
                    },
                    sort_keys=True,
                )
            )
            return 0
        candidate = args.candidate
        if candidate is None:
            raise DifferentialError("--candidate is required unless --domain-only is used")
        candidate = candidate.resolve()
        if not candidate.is_file():
            raise DifferentialError("candidate ELF not found: " + str(candidate))
        guest = guest_preflight(args.limactl, args.vm)
        run_id = args.run_id or ("run-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
        stage_root = args.stage_root.resolve()
        job = stage_job(fixture, candidate, domain["inputs"], stage_root, run_id)
        observations = run_guest_differential(
            job,
            limactl=args.limactl,
            vm=args.vm,
            timeout=args.timeout,
            guest_timeout=args.guest_timeout,
        )
        write_json(job / "guest-original.json", observations["original"])
        write_json(job / "guest-candidate.json", observations["candidate"])
        result = build_result(
            fixture=fixture,
            contract=contract,
            contract_path=contract_path,
            cases_path=cases_path,
            candidate=candidate,
            domain=domain,
            observations=observations,
            guest=guest,
            now=args.now,
        )
        result["observations"]["original"]["file_sha256"] = sha256_file(job / "guest-original.json")
        result["observations"]["candidate"]["file_sha256"] = sha256_file(
            job / "guest-candidate.json"
        )
        result["guest"]["wall_seconds"] = observations["wall_seconds"]
        write_json(out, result)
        if not args.keep_stage:
            shutil.rmtree(job, ignore_errors=True)
        print(
            json.dumps(
                {
                    "status": "ok",
                    "outcome": result["outcome"],
                    "fixture_id": result["fixture_id"],
                    "inputs": len(domain["inputs"]),
                    "diffs": [
                        row["id"] + ":" + ",".join(row["diff_fields"])
                        for row in result["diffs"][:10]
                    ],
                    "deterministic_sha256": result["deterministic_sha256"],
                    "out": str(out),
                },
                sort_keys=True,
            )
        )
        return 0 if result["outcome"] == "verified" else 1
    except DifferentialError as exc:
        print(json.dumps({"status": "error", "error": str(exc)}, sort_keys=True))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
