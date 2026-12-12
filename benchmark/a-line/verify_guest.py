#!/usr/bin/env python3
"""Verify the A-line corpus originals inside the Lima Linux guest.

The macOS host never executes an ELF.  This driver:

1. reads benchmark/a-line/manifest.json and checks every case file hash;
2. packs the case directories plus guest/run_cases.py into one tar.gz;
3. transfers it to the Lima guest as base64 over stdin;
4. runs guest/run_cases.py once per case with the original vuln.elf;
5. pulls the observations back as base64 and compares every case's observed
   original behaviour with the frozen cases/cases.json expected_original row;
6. writes benchmark/a-line/guest-verification.json with per-case evidence
   hashes (binary SHA-256, cases SHA-256, observation SHA-256).

The corpus generation manifest stays deterministic; this evidence file records a
guest run and therefore carries guest environment facts and a timestamp.

Usage:
    python benchmark/a-line/verify_guest.py
    python benchmark/a-line/verify_guest.py --guest binaryrepair
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import shutil
import subprocess
import sys
import tarfile
import time
from pathlib import Path

NL = chr(10)
CORPUS = Path(__file__).resolve().parent
ROOT = CORPUS.parents[1]
GUEST_WORK = "/tmp/a-line-verify"
BEGIN = "A_LINE_OBS_BEGIN"
END = "A_LINE_OBS_END"
RUNNER = "runner/run_cases.py"
CASES = "cases"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _run_guest(guest: str, script: str, stdin: bytes | None = None) -> subprocess.CompletedProcess:
    command = ["limactl", "shell", guest, "--", "bash", "-lc", script]
    return subprocess.run(command, input=stdin, capture_output=True, timeout=900, check=False)


def _pack(corpus: Path, manifest: dict) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for entry in manifest["cases"]:
            case_dir = corpus / entry["dir"]
            for relative in ("vuln.elf", "cases/cases.json", "cases/poc.txt"):
                path = case_dir / relative
                archive.add(str(path), arcname=f"{CASES}/{entry['dir']}/{relative}")
        archive.add(str(ROOT / "guest" / "run_cases.py"), arcname=RUNNER)
    return buffer.getvalue()


def _obs_script(timeout: float) -> str:
    lines = [
        "set -u",
        f"rm -rf {GUEST_WORK}",
        f"mkdir -p {GUEST_WORK}/cases {GUEST_WORK}/obs",
        f"cd {GUEST_WORK}",
        "base64 -d > corpus.tar.gz",
        "tar xzf corpus.tar.gz",
        "status=0",
        "for d in cases/*/; do",
        '  name=$(basename "$d")',
        '  python3 runner/run_cases.py --fixture "$d" --out "obs/$name.json" '
        f'--timeout {timeout:g} >/dev/null 2>"obs/$name.stderr" || status=1',
        "done",
        "echo " + BEGIN,
        "tar czf obs.tar.gz obs",
        "base64 -w0 obs.tar.gz",
        "echo",
        "echo " + END,
        "exit $status",
    ]
    return NL.join(lines)


def _env_script() -> str:
    return (
        "uname -srm"
        + ";"
        + "python3 --version"
        + ";"
        + ("head -1 /proc/sys/fs/binfmt_misc/qemu-x86_64 2>/dev/null")
    )


def _extract_observations(stdout: bytes) -> bytes:
    text = stdout.decode("ascii", errors="replace")
    start = text.find(BEGIN)
    end = text.find(END)
    if start < 0 or end < 0 or end < start:
        raise RuntimeError("guest observation markers not found: " + text[-400:])
    payload = text[start + len(BEGIN) : end].strip()
    return base64.b64decode(payload)


def _decode_observations(payload: bytes) -> dict[str, dict]:
    observations: dict[str, dict] = {}
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
        for member in archive.getmembers():
            if not member.isfile() or not member.name.endswith(".json"):
                continue
            handle = archive.extractfile(member)
            if handle is None:  # pragma: no cover - defensive
                continue
            data = handle.read()
            document = json.loads(data.decode("utf-8"))
            case_id = Path(member.name).stem
            document["_file_sha256"] = _sha256(data)
            observations[case_id] = document
    return observations


def _decoded(observation: dict) -> dict:
    return {
        "exit_code": observation.get("exit_code"),
        "signal": observation.get("signal"),
        "timed_out": bool(observation.get("timed_out")),
        "stdout": base64.b64decode(observation.get("stdout_b64", "") or "").decode(
            "utf-8", errors="replace"
        ),
        "stderr": base64.b64decode(observation.get("stderr_b64", "") or "").decode(
            "utf-8", errors="replace"
        ),
    }


def _compare(expected: dict, observed: dict) -> list[str]:
    problems: list[str] = []
    if observed["timed_out"]:
        problems.append("observed timeout")
        return problems
    if "signal" in expected:
        if observed["signal"] != expected["signal"]:
            problems.append(
                f"signal: expected {expected['signal']!r}, observed {observed['signal']!r}"
            )
        return problems
    if expected.get("crash_or_undefined"):
        if observed["signal"] is None and observed["exit_code"] in (0, 1):
            problems.append("expected crash_or_undefined, observed clean exit")
        return problems
    if observed["exit_code"] != expected.get("exit_code"):
        problems.append(
            f"exit_code: expected {expected.get('exit_code')!r}, observed {observed['exit_code']!r}"
        )
    if observed["stdout"] != expected.get("stdout", ""):
        problems.append(
            f"stdout: expected {expected.get('stdout', '')[:80]!r}, "
            f"observed {observed['stdout'][:80]!r}"
        )
    if observed["stderr"] != expected.get("stderr", ""):
        problems.append(
            f"stderr: expected {expected.get('stderr', '')[:80]!r}, "
            f"observed {observed['stderr'][:80]!r}"
        )
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", type=Path, default=CORPUS)
    parser.add_argument("--guest", default="binaryrepair")
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="per-case subprocess timeout passed to guest/run_cases.py (qemu is slow)",
    )
    parser.add_argument("--keep-guest-work", action="store_true")
    args = parser.parse_args(argv)

    corpus = args.corpus.resolve()
    manifest_path = corpus / "manifest.json"
    manifest = _load_json(manifest_path)
    manifest_sha = _sha256(manifest_path.read_bytes())
    out_path = args.out if args.out is not None else corpus / "guest-verification.json"

    integrity: list[str] = []
    for entry in manifest["cases"]:
        for name, digest in entry["sha256"].items():
            path = corpus / entry["dir"] / name
            if not path.is_file():
                integrity.append(f"{entry['case_id']}/{name}: missing")
            elif _sha256(path.read_bytes()) != digest:
                integrity.append(f"{entry['case_id']}/{name}: sha256 mismatch")
    if integrity:
        for problem in integrity:
            print("integrity failed: " + problem, file=sys.stderr)
        return 2

    started_at = _now()
    if shutil.which("limactl") is None:
        print("limactl is not on PATH", file=sys.stderr)
        return 2
    environment_result = _run_guest(args.guest, _env_script())
    environment = environment_result.stdout.decode("utf-8", errors="replace").splitlines()

    archive = _pack(corpus, manifest)
    transfer = _run_guest(args.guest, _obs_script(args.timeout), stdin=base64.b64encode(archive))
    if transfer.returncode != 0:
        print(
            "guest run failed: " + transfer.stderr.decode("utf-8", errors="replace")[-2000:],
            file=sys.stderr,
        )
        return 2
    observations = _decode_observations(_extract_observations(transfer.stdout))

    rows: list[dict] = []
    matched = 0
    mismatched = 0
    for entry in manifest["cases"]:
        case_id = entry["case_id"]
        case_dir = corpus / entry["dir"]
        cases_document = _load_json(case_dir / "cases" / "cases.json")
        observation = observations.get(case_id)
        row: dict = {
            "case_id": case_id,
            "class": entry["class"],
            "cwe": entry["cwe"],
            "vuln_elf_sha256": entry["sha256"]["vuln.elf"],
            "cases_sha256": entry["sha256"]["cases/cases.json"],
            "cases_checked": len(cases_document["cases"]),
        }
        if observation is None:
            row.update({"status": "missing_observations", "mismatches": ["no observation file"]})
            mismatched += 1
            rows.append(row)
            continue
        problems: list[str] = []
        if observation.get("binary", {}).get("sha256") != entry["sha256"]["vuln.elf"]:
            problems.append("observation binary sha256 does not match the corpus manifest")
        observed_by_id = {item.get("id"): _decoded(item) for item in observation.get("cases", [])}
        for case in cases_document["cases"]:
            observed = observed_by_id.get(case["id"])
            if observed is None:
                problems.append(f"{case['id']}: missing observation")
                continue
            for problem in _compare(case["expected_original"], observed):
                problems.append(f"{case['id']}: {problem}")
        row.update(
            {
                "observations_sha256": observation["_file_sha256"],
                "status": "matched" if not problems else "mismatch",
                "mismatches": problems,
            }
        )
        if problems:
            mismatched += 1
        else:
            matched += 1
        rows.append(row)

    summary = {
        "cases": len(rows),
        "matched": matched,
        "mismatched": mismatched,
        "cases_by_class": {},
    }
    for row in rows:
        summary["cases_by_class"][row["class"]] = summary["cases_by_class"].get(row["class"], 0) + 1
    payload = {
        "schema_version": 1,
        "corpus": "a-line",
        "kind": "guest-original-observation-check",
        "checked_by": "benchmark/a-line/verify_guest.py",
        "manifest_path": "benchmark/a-line/manifest.json",
        "manifest_sha256": manifest_sha,
        "started_at": started_at,
        "finished_at": _now(),
        "guest": {
            "limactl_shell": args.guest,
            "environment": environment,
        },
        "note": (
            "Only the original vuln.elf is executed, inside the Lima guest. The "
            "host never executes an ELF. expected_original is compared with the "
            "guest observation; expected_candidate is not exercised here."
        ),
        "cases": rows,
        "summary": summary,
    }
    out_path.write_text(json.dumps(payload, indent=2) + NL, encoding="utf-8")
    print(
        json.dumps(
            {
                "out": str(out_path),
                "summary": summary,
                "verification_sha256": _sha256(out_path.read_bytes()),
            },
            indent=2,
            sort_keys=True,
        )
    )
    if args.keep_guest_work:
        print("guest work kept at " + GUEST_WORK)
    else:
        subprocess.run(
            ["limactl", "shell", args.guest, "--", "bash", "-lc", f"rm -rf {GUEST_WORK}"],
            capture_output=True,
            check=False,
        )
    return 0 if mismatched == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
