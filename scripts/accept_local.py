#!/usr/bin/env python3
"""One-command offline replay of the frozen seven-class baseline evidence.

LEGACY FROZEN BASELINE ONLY. This script replays the 2026-12-14 morning local
acceptance for the seven controlled fixtures. It is not the current generality
acceptance and does not exercise the S1 Strategy Artifact engine, the
independent contract-compliance checker, or the B-line gate. See
docs/plan/33-generality-progress-reset.md for the current state and blockers.

The 2026-12-14 acceptance needs to re-run the host-side baseline checks, the
offline multi-class chain, the real Lima guest executions and the signed G3
replay with one command and without network access.  This script is that command.

For every registered multi-class fixture it produces original.json,
candidate.json and verdict.json in --out-dir; it replays the signed G3
stack-overflow evidence, and it writes matrix.json, summary.json and summary.md
with the seven-class matrix, every command/exit code, the guest environment and
the sha256 of every artifact.

Guarantees enforced by the script:

* no network command or URL is invoked (network tokens are rejected);
* no fixture ELF is executed on the host --- guest fixtures are copied to
  /tmp/accept-local-<fixture> inside the Lima VM and executed only there;
* every subprocess is recorded with its exit code and a full log; failures are
  reported and make the process exit non-zero instead of being hidden.

Typical use (from the repository root, with the host venv python)::

    python scripts/accept_local.py --all
    python scripts/accept_local.py --skip-guest --out-dir /tmp/accept-local
    python scripts/accept_local.py --fixtures heap-overflow-01
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

REGISTRY_PATH = ROOT / "fixtures" / "registry.json"
DEFAULT_OUT_DIR = ROOT / "docs" / "plan" / "evidence" / "local-2026-12-12"
WORK_DIR = ROOT / "var" / "local-accept"
G3_DIR = ROOT / "docs" / "plan" / "evidence" / "g3"
STACK_FIXTURE = "stack-overflow-01"
G3_EVIDENCE_NAME = "g3"
VERIFIED = "verified_against_stated_criteria"
V_COLUMNS = ("V0", "V1", "V2", "V3", "V4", "V5")
DEFAULT_INSTANCE = "binaryrepair"
MARKER_ORIGINAL = "@@@ORIGINAL@@@"
MARKER_CANDIDATE = "@@@CANDIDATE@@@"
TICK = chr(96)
TICK3 = TICK * 3
#: Programs that would make the acceptance depend on the network.
NETWORK_PROGRAMS = frozenset(
    {"curl", "wget", "ssh", "scp", "sftp", "rsync", "nc", "ncat", "telnet", "ftp", "pip", "pip3"}
)


class ReplayError(Exception):
    """A fatal configuration or setup problem; the process exits with status 2."""


def _utc_now() -> str:
    """Return the current UTC timestamp in the evidence format."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_file(path: Path) -> str:
    """Return the sha256 of a file, streamed so large artifacts stay bounded."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _first_line(text: str) -> str:
    """Return the first non-empty stripped line, or an empty string."""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped:
            return stripped
    return ""


def _v_marks(criteria: dict[str, str]) -> dict[str, str]:
    """Map the V0-V5 columns to single-letter marks for the Markdown matrix."""
    marks: dict[str, str] = {}
    for index in range(6):
        prefix = f"V{index}-"
        status = next((value for key, value in criteria.items() if key.startswith(prefix)), None)
        marks[f"V{index}"] = {"pass": "P", "fail": "F", "not_run": "-"}.get(status or "", "-")
    return marks


def _parse_verdict_sha(stdout: str) -> str | None:
    """Read verdict_sha256 from the verifier CLI's last JSON stdout line."""
    for line in reversed(stdout.splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        value = payload.get("verdict_sha256")
        if isinstance(value, str):
            return value
    return None


def _verdict_sha(document: dict[str, Any]) -> str | None:
    """Compute the reproducible verdict hash with the repository's own helper."""
    try:
        from pipeline.verify.canonical import verdict_sha256
    except Exception:  # noqa: BLE001 - the hash is a convenience, never a gate
        return None
    try:
        return str(verdict_sha256(document))
    except Exception:  # noqa: BLE001 - keep the replay running without the hash
        return None


def _extract_guest_json(stdout: str) -> tuple[str, str] | None:
    """Split the guest runner's stdout into the two observation documents."""
    original = re.search(rf"^{re.escape(MARKER_ORIGINAL)}[ \t]*$", stdout, re.MULTILINE)
    candidate = re.search(rf"^{re.escape(MARKER_CANDIDATE)}[ \t]*$", stdout, re.MULTILINE)
    if original is None or candidate is None or candidate.start() <= original.end():
        return None
    original_text = stdout[original.end() : candidate.start()].strip()
    candidate_text = stdout[candidate.end() :].strip()
    if not original_text or not candidate_text:
        return None
    return original_text, candidate_text


def _display_command(argv: list[str]) -> str:
    """Render one command for the Markdown table, bounded to a readable length."""
    try:
        text = shlex.join(argv)
    except (TypeError, ValueError):
        text = " ".join(str(part) for part in argv)
    text = text.replace("\n", " ; ")
    if len(text) > 180:
        text = text[:177] + "…"
    return text


def _md(value: object) -> str:
    """Escape one value for a Markdown table cell."""
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def _tail(text: str, limit: int = 4000) -> str:
    """Keep the tail of a stream for the machine-readable failure record."""
    if len(text) <= limit:
        return text
    return text[-limit:]


def _coerce_text(value: object) -> str:
    """Coerce a timeout payload (bytes, str or None) into text."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _slug(text: str) -> str:
    """Turn a label into a safe log-file suffix."""
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "-", text).strip("-").lower()
    return cleaned or "command"


@dataclass
class CommandRecord:
    """One recorded subprocess invocation."""

    step: str
    label: str
    argv: list[str]
    returncode: int | None
    duration_s: float
    log: str
    error: str | None = None
    stdout: str = ""
    stderr: str = ""

    def to_dict(self) -> dict[str, object]:
        """Return the summary projection (full streams stay in the log file)."""
        payload: dict[str, object] = {
            "step": self.step,
            "label": self.label,
            "argv": self.argv,
            "exit_code": self.returncode,
            "duration_s": self.duration_s,
            "log": self.log,
        }
        if self.error is not None:
            payload["error"] = self.error
        return payload


class Replay:
    """State and steps of one local acceptance replay."""

    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.quiet = bool(args.quiet)
        self.skip_guest_requested = bool(args.skip_guest)
        self.out_dir = Path(args.out_dir).expanduser().resolve()
        if self.out_dir == ROOT:
            raise ReplayError("--out-dir must not be the repository root")
        self.work_dir = WORK_DIR
        self.logs_dir = self.out_dir / "logs"
        self.python = self._resolve_python()
        self.limactl = self._resolve_limactl()
        self.instance = os.environ.get("ACCEPT_LIMA_INSTANCE", DEFAULT_INSTANCE).strip()
        self.registry = self._load_registry()
        self.registry_by_id = {entry["fixture_id"]: entry for entry in self.registry}
        self.default_fixtures = self._default_fixtures()
        self.selected = self._select_fixtures()
        self.guest_fixtures = [name for name in self.selected if name != STACK_FIXTURE]
        self.replay_stack = STACK_FIXTURE in self.selected
        self.commands: list[CommandRecord] = []
        self.failures: list[dict[str, object]] = []
        self.skips: list[dict[str, str]] = []
        self.matrix: list[dict[str, object]] = []
        self.baseline: dict[str, object] = {}
        self.offline: dict[str, object] = {}
        self.guest: dict[str, Any] = {"status": "not_run"}
        self.replay: dict[str, object] = {"status": "not_run"}
        self.environment: dict[str, Any] = {}
        self.started_at = _utc_now()
        self.finished_at = self.started_at
        self.duration_s = 0.0

    # -- configuration -----------------------------------------------------
    @staticmethod
    def _resolve_python() -> str:
        override = os.environ.get("ACCEPT_PYTHON", "").strip()
        return override or sys.executable

    @staticmethod
    def _resolve_limactl() -> str | None:
        override = os.environ.get("ACCEPT_LIMACTL", "").strip()
        if override:
            return override
        return shutil.which("limactl")

    @staticmethod
    def _load_registry() -> list[dict[str, Any]]:
        try:
            payload = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ReplayError(f"cannot read {REGISTRY_PATH}: {exc}") from exc
        fixtures = payload.get("fixtures")
        if not isinstance(fixtures, list):
            raise ReplayError(f"{REGISTRY_PATH} has no fixtures list")
        return fixtures

    def _default_fixtures(self) -> list[str]:
        """Return the repairable schema-2 fixtures plus the signed stack replay.

        Analysis-only registry entries (``evidence == "static_only"`` with no
        repair primitive) are not part of the legacy repair acceptance.  They
        used to leak into the default set and break demo_multiclass/formal.
        """
        names = [
            str(entry["fixture_id"])
            for entry in self.registry
            if int(entry.get("contract_schema", 1)) == 2
            and entry.get("evidence") != "static_only"
            and bool(entry.get("primitives"))
        ]
        if STACK_FIXTURE not in names:
            names.append(STACK_FIXTURE)
        return names

    def _select_fixtures(self) -> list[str]:
        if self.args.all and self.args.fixtures:
            raise ReplayError("--all and --fixtures are mutually exclusive")
        if not self.args.fixtures:
            return list(self.default_fixtures)
        selected: list[str] = []
        for item in self.args.fixtures:
            for name in item.split(","):
                name = name.strip()
                if name and name not in selected:
                    selected.append(name)
        unknown = [name for name in selected if name not in self.default_fixtures]
        if unknown:
            known = ", ".join(self.default_fixtures)
            raise ReplayError(f"unknown fixture(s): {', '.join(unknown)}; known: {known}")
        if not selected:
            raise ReplayError("--fixtures selected no fixture")
        return selected

    # -- output helpers ----------------------------------------------------
    def say(self, message: str) -> None:
        if not self.quiet:
            print(message)

    def fail(self, step: str, message: str, record: CommandRecord | None = None) -> None:
        entry: dict[str, object] = {"step": step, "message": message}
        if record is not None:
            entry["log"] = record.log
            if record.returncode is not None:
                entry["exit_code"] = record.returncode
            if record.error is not None:
                entry["error"] = record.error
            if record.stderr:
                entry["stderr_tail"] = _tail(record.stderr)
        self.failures.append(entry)
        print(f"accept_local: FAILURE [{step}] {message}", file=sys.stderr)

    def skip(self, step: str, message: str) -> None:
        self.skips.append({"step": step, "message": message})
        self.say(f"  ~ skipped: {message}")

    def rel(self, path: Path) -> str:
        """Return a repository-relative path when possible, else an absolute one."""
        resolved = path.resolve()
        try:
            return str(resolved.relative_to(ROOT))
        except ValueError:
            return str(resolved)

    @staticmethod
    def _status(record: CommandRecord) -> str:
        if record.error == "not_found":
            return "not_found"
        if record.error == "timeout":
            return "timeout"
        return "pass" if record.returncode == 0 else "fail"

    # -- command execution -------------------------------------------------
    def run_command(
        self,
        step: str,
        label: str,
        argv: list[str],
        *,
        timeout: float = 600.0,
        log_name: str | None = None,
        cwd: Path = ROOT,
    ) -> CommandRecord:
        """Run one command, log it, record it and return it; never raise on failure."""
        argv = [str(part) for part in argv]
        self._assert_offline(argv)
        log_path = self.logs_dir / (log_name or f"{len(self.commands):02d}-{_slug(label)}.log")
        started = time.monotonic()
        stdout = ""
        stderr = ""
        error: str | None = None
        returncode: int | None = None
        try:
            proc = subprocess.run(
                argv,
                cwd=str(cwd),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
            returncode, stdout, stderr = proc.returncode, proc.stdout, proc.stderr
        except FileNotFoundError as exc:
            error = "not_found"
            stderr = f"{argv[0]}: {exc}"
        except subprocess.TimeoutExpired as exc:
            error = "timeout"
            stdout = _coerce_text(exc.stdout)
            stderr = _coerce_text(exc.stderr) + f"\nTimed out after {timeout} s"
        except OSError as exc:
            error = "os_error"
            stderr = f"{type(exc).__name__}: {exc}"
        duration = time.monotonic() - started
        exit_label = returncode if returncode is not None else error
        header = "\n".join(
            [
                f"$ {_display_command(argv)}",
                f"# step={step} label={label} started={_utc_now()} duration_s={duration:.3f}",
                f"# exit_code={exit_label}",
                "--- stdout ---",
            ]
        )
        log_path.write_text(
            header + "\n" + stdout + "\n--- stderr ---\n" + stderr, encoding="utf-8"
        )
        record = CommandRecord(
            step=step,
            label=label,
            argv=argv,
            returncode=returncode,
            duration_s=round(duration, 3),
            log=self.rel(log_path),
            error=error,
            stdout=stdout,
            stderr=stderr,
        )
        self.commands.append(record)
        self.say(f"  - {label}: {self._status(record)} ({duration:.2f}s)")
        return record

    @staticmethod
    def _assert_offline(argv: list[str]) -> None:
        for token in argv:
            if re.match(r"^(?:https?|ftp)://", token):
                raise ReplayError(f"network URL in command is not allowed: {token}")
        program = Path(argv[0]).name
        if program in NETWORK_PROGRAMS:
            raise ReplayError(f"network program is not allowed: {program}")
        if Path(argv[0]).suffix == ".elf":
            raise ReplayError(f"refusing to execute a fixture ELF on the host: {argv[0]}")

    # -- lifecycle ---------------------------------------------------------
    def prepare(self) -> None:
        """Create the output/log directories and clear stale per-run logs."""
        if self.out_dir.exists() and not self.out_dir.is_dir():
            raise ReplayError(f"--out-dir is not a directory: {self.out_dir}")
        self.out_dir.mkdir(parents=True, exist_ok=True)
        if self.logs_dir.exists():
            shutil.rmtree(self.logs_dir)
        self.logs_dir.mkdir()
        self.work_dir.mkdir(parents=True, exist_ok=True)

    def execute(self) -> None:
        """Run every step; a fatal configuration error propagates as ReplayError."""
        self.collect_environment()
        self.run_baseline()
        self.run_offline_chain()
        if self.replay_stack:
            self.replay_g3()
        else:
            self.replay = {"status": "not_run", "reason": "stack-overflow-01 not selected"}
            self.skip("g3", "signed G3 replay skipped: stack-overflow-01 not selected")
        self.run_guest_chain()

    def run(self) -> int:
        """Execute the replay, write the summary and return the acceptance exit code."""
        started = time.monotonic()
        try:
            self.prepare()
        except (OSError, ReplayError) as exc:
            print(f"accept_local: {exc}", file=sys.stderr)
            return 2
        try:
            self.execute()
        except ReplayError as exc:
            print(f"accept_local: {exc}", file=sys.stderr)
            return 2
        except Exception as exc:  # noqa: BLE001 - never hide an unexpected failure
            self.fail("internal", f"{type(exc).__name__}: {exc}")
        self.finished_at = _utc_now()
        self.duration_s = round(time.monotonic() - started, 3)
        try:
            self.finish()
        except OSError as exc:
            print(f"accept_local: cannot write the summary: {exc}", file=sys.stderr)
            return 1
        if self.failures:
            self.say("")
            self.say(
                f"accept_local: FAIL in {self.duration_s:.1f}s "
                f"({len(self.failures)} failure(s)); see {self.rel(self.out_dir / 'summary.md')}"
            )
            return 1
        self.say("")
        self.say(
            f"accept_local: PASS in {self.duration_s:.1f}s; "
            f"see {self.rel(self.out_dir / 'summary.md')}"
        )
        return 0

    # -- environment -------------------------------------------------------
    def collect_environment(self) -> None:
        self.say("[0/4] environment")
        script_path = Path(__file__).resolve()
        self.environment["host"] = {
            "uname": " ".join(os.uname()),
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python_version": platform.python_version(),
            "python_executable": self.python,
            "cwd": os.getcwd(),
            "started_at": self.started_at,
            "accept_script": self.rel(script_path),
            "accept_script_sha256": _sha256_file(script_path),
        }
        repo: dict[str, object] = {"root": str(ROOT)}
        commit = self.run_command(
            "environment",
            "git rev-parse HEAD",
            ["git", "rev-parse", "HEAD"],
            timeout=60,
            log_name="00-git-head.log",
        )
        repo["commit"] = commit.stdout.strip() if commit.returncode == 0 else None
        if commit.returncode != 0:
            self.fail("environment", "cannot resolve the git commit", commit)
        branch = self.run_command(
            "environment",
            "git branch --show-current",
            ["git", "branch", "--show-current"],
            timeout=60,
            log_name="00-git-branch.log",
        )
        repo["branch"] = branch.stdout.strip() if branch.returncode == 0 else None
        status = self.run_command(
            "environment",
            "git status --porcelain",
            ["git", "status", "--porcelain"],
            timeout=60,
            log_name="00-git-status.log",
        )
        if status.returncode == 0:
            dirty = [line for line in status.stdout.splitlines() if line.strip()]
            repo["dirty"] = bool(dirty)
            repo["dirty_files"] = dirty
        else:
            repo["dirty"] = None
            self.fail("environment", "cannot read the git working-tree status", status)
        self.environment["repo"] = repo
        tools: dict[str, object] = {
            "python": self.python,
            "limactl": self.limactl,
            "ruff": shutil.which("ruff"),
        }
        if tools["ruff"]:
            tools["ruff_version"] = self._tool_version(
                "ruff --version", [str(tools["ruff"]), "--version"], "00-ruff-version.log"
            )
        if self.limactl:
            tools["limactl_version"] = self._tool_version(
                "limactl --version", [self.limactl, "--version"], "00-limactl-version.log"
            )
        tools["pytest_version"] = self._tool_version(
            "pytest --version",
            [self.python, "-m", "pytest", "--version"],
            "00-pytest-version.log",
        )
        self.environment["tools"] = tools

    def _tool_version(self, label: str, argv: list[str], log_name: str) -> str | None:
        record = self.run_command("environment", label, argv, timeout=60, log_name=log_name)
        if record.returncode != 0:
            return None
        return _first_line(record.stdout or record.stderr) or None

    # -- baseline ----------------------------------------------------------
    def run_baseline(self) -> None:
        self.say("[1/4] baseline checks")
        baseline: dict[str, object] = {}
        ruff = shutil.which("ruff")
        if ruff is None:
            baseline["ruff"] = "skipped"
            self.skip("baseline", "ruff not found on PATH; the lint check was skipped")
        else:
            record = self.run_command(
                "baseline",
                "ruff check .",
                [ruff, "check", "."],
                timeout=300,
                log_name="01-ruff.log",
            )
            baseline["ruff"] = self._status(record)
            if record.returncode != 0:
                self.fail("baseline", "ruff check . failed", record)
        collect = self.run_command(
            "baseline",
            "pytest --collect-only",
            [self.python, "-m", "pytest", "--collect-only", "-m", "not guest"],
            timeout=300,
            log_name="01-pytest-collect.log",
        )
        count: int | None = None
        if collect.returncode == 0:
            match = re.search(r"(\d+) tests? collected", collect.stdout + collect.stderr)
            if match:
                count = int(match.group(1))
        baseline["pytest_collected"] = count
        if collect.returncode != 0:
            self.fail("baseline", "pytest --collect-only failed", collect)
        tests = self.run_command(
            "baseline",
            'pytest -q -m "not guest"',
            [self.python, "-m", "pytest", "-q", "-m", "not guest"],
            timeout=1800,
            log_name="01-pytest.log",
        )
        baseline["pytest"] = self._status(tests)
        if tests.returncode != 0:
            self.fail("baseline", "pytest -q -m 'not guest' failed", tests)
        modules = self.run_command(
            "baseline",
            "scripts/check_modules.py",
            [self.python, "scripts/check_modules.py"],
            timeout=120,
            log_name="01-check-modules.log",
        )
        if modules.returncode == 0:
            baseline["check_modules"] = "pass"
        elif self._looks_like_missing_base(modules):
            baseline["check_modules"] = "skipped"
            self.skip(
                "baseline",
                "scripts/check_modules.py cannot diff against its base ref; the check was skipped",
            )
        else:
            baseline["check_modules"] = "fail"
            self.fail("baseline", "scripts/check_modules.py failed", modules)
        self.baseline = baseline

    @staticmethod
    def _looks_like_missing_base(record: CommandRecord) -> bool:
        text = (record.stdout + "\n" + record.stderr).lower()
        tokens = (
            "git diff failed",
            "unknown revision",
            "bad revision",
            "ambiguous argument",
            "fatal: not a git repository",
        )
        return any(token in text for token in tokens)

    # -- offline chain -----------------------------------------------------
    def run_offline_chain(self) -> None:
        self.say("[2/4] offline chain")
        failures_before = len(self.failures)
        steps: dict[str, str] = {}
        demo_dir = self.work_dir / "demo-multiclass"
        if self.guest_fixtures:
            record = self.run_command(
                "offline",
                "scripts/demo_multiclass.py",
                [
                    self.python,
                    "scripts/demo_multiclass.py",
                    "--out",
                    str(demo_dir),
                    "--fixtures",
                    ",".join(self.guest_fixtures),
                ],
                timeout=600,
                log_name="02-demo-multiclass.log",
            )
            steps["demo_multiclass"] = self._status(record)
            if record.returncode != 0:
                self.fail("offline", "scripts/demo_multiclass.py failed", record)
        else:
            steps["demo_multiclass"] = "skipped"
            self.skip("offline", "demo_multiclass skipped: no schema-2 fixture selected")
        formal_out = self.out_dir / "formal"
        record = self.run_command(
            "offline",
            "scripts/formal_verify.py",
            [self.python, "scripts/formal_verify.py", "--out", str(formal_out)],
            timeout=600,
            log_name="02-formal-verify.log",
        )
        steps["formal_verify"] = self._status(record)
        if record.returncode != 0:
            self.fail("offline", "scripts/formal_verify.py failed", record)
        benchmark_out = self.work_dir / "benchmark.json"
        record = self.run_command(
            "offline",
            "scripts/run_benchmark.py",
            [
                self.python,
                "scripts/run_benchmark.py",
                "--root",
                "fixtures",
                "--out",
                str(benchmark_out),
            ],
            timeout=600,
            log_name="02-run-benchmark.log",
        )
        steps["run_benchmark"] = self._status(record)
        if record.returncode != 0:
            self.fail("offline", "scripts/run_benchmark.py failed", record)
        case_record = self._run_case_verdict()
        steps["case_verdict"] = self._status(case_record) if case_record is not None else "skipped"
        if case_record is not None and case_record.returncode != 0:
            self.fail("offline", "scripts/case_verdict.py failed", case_record)
        eval_out = self.work_dir / "eval"
        record = self.run_command(
            "offline",
            "scripts/evaluate_suite.py",
            [self.python, "scripts/evaluate_suite.py", "--out", str(eval_out)],
            timeout=600,
            log_name="02-evaluate-suite.log",
        )
        steps["evaluate_suite"] = self._status(record)
        if record.returncode != 0:
            self.fail("offline", "scripts/evaluate_suite.py failed", record)
        self.offline = {
            "status": "pass" if len(self.failures) == failures_before else "fail",
            "steps": steps,
        }

    def _run_case_verdict(self) -> CommandRecord | None:
        evidence = ROOT / "docs" / "plan" / "evidence" / "auto-live-v5-2026-12-12" / "guest"
        cases = ROOT / "fixtures" / "null-deref-01" / "cases" / "cases.json"
        original = evidence / "original.json"
        candidate = evidence / "candidate.json"
        missing = [self.rel(path) for path in (cases, original, candidate) if not path.is_file()]
        if missing:
            self.skip(
                "offline",
                "scripts/case_verdict.py skipped: committed live evidence is missing ("
                + ", ".join(missing)
                + ")",
            )
            return None
        return self.run_command(
            "offline",
            "scripts/case_verdict.py",
            [
                self.python,
                "scripts/case_verdict.py",
                "--cases",
                str(cases),
                "--original",
                str(original),
                "--candidate",
                str(candidate),
            ],
            timeout=120,
            log_name="02-case-verdict.log",
        )

    # -- signed G3 replay --------------------------------------------------
    def replay_g3(self) -> None:
        self.say("[3/4] signed G3 replay (not re-executed)")
        target_dir = self.out_dir / G3_EVIDENCE_NAME
        target_dir.mkdir(parents=True, exist_ok=True)
        verdict_source = G3_DIR / "verdict.json"
        if not verdict_source.is_file():
            self.replay = {"status": "failed", "reason": "signed G3 verdict is missing"}
            self.fail("g3", f"signed G3 verdict is missing: {self.rel(verdict_source)}")
            return
        files: list[dict[str, object]] = []
        shutil.copy2(verdict_source, target_dir / "verdict.json")
        files.append(
            {
                "name": "verdict.json",
                "source": self.rel(verdict_source),
                "sha256": _sha256_file(verdict_source),
            }
        )
        observations_source = G3_DIR / "observations-candidate-wsl2.json"
        if observations_source.is_file():
            shutil.copy2(observations_source, target_dir / "observations-candidate-wsl2.json")
            files.append(
                {
                    "name": "observations-candidate-wsl2.json",
                    "source": self.rel(observations_source),
                    "sha256": _sha256_file(observations_source),
                }
            )
        else:
            self.skip(
                "g3",
                f"optional signed G3 observations are missing: {self.rel(observations_source)}",
            )
        document = json.loads((target_dir / "verdict.json").read_text(encoding="utf-8"))
        verdict_sha = _verdict_sha(document)
        self.matrix.append(
            self._matrix_row(
                STACK_FIXTURE, G3_EVIDENCE_NAME, document, verdict_sha, "replayed-signed-g3", True
            )
        )
        lines = [
            "# Signed G3 replay (CWE-121 stack-overflow-01)",
            "",
            "Replayed, not re-executed. The files in this directory are byte copies of the",
            f"signed G3 evidence committed at {TICK}{self.rel(G3_DIR)}{TICK}; the replay ran at "
            f"{self.started_at}.",
            "",
        ]
        for item in files:
            lines.append(
                f"- {TICK}{item['name']}{TICK} sha256 {TICK}{item['sha256']}{TICK} "
                f"(source {TICK}{item['source']}{TICK})"
            )
        lines += [
            "",
            "The fixture is schema 1 (gcc build) and keeps its signed WSL2 guest verdict; it is",
            "included here so the seven-class matrix has a signed reference case. "
            "Replaying it does",
            "not execute the ELF on the host or in the Lima guest. See",
            f"{TICK}docs/plan/evidence/G3-RECORD.md{TICK}.",
            "",
        ]
        (target_dir / "README.md").write_text("\n".join(lines), encoding="utf-8")
        self.replay = {
            "status": "replayed",
            "not_reexecuted": True,
            "source_dir": self.rel(G3_DIR),
            "target_dir": self.rel(target_dir),
            "files": files,
        }

    # -- guest chain -------------------------------------------------------
    def run_guest_chain(self) -> None:
        if self.skip_guest_requested:
            self.guest = {"status": "not_run", "reason": "--skip-guest"}
            self.skip("guest", "guest execution skipped by --skip-guest")
            self._sync_guest_environment()
            return
        if not self.guest_fixtures:
            self.guest = {"status": "not_run", "reason": "no schema-2 fixture selected"}
            self.skip("guest", "guest execution skipped: no schema-2 fixture selected")
            self._sync_guest_environment()
            return
        self.say("[4/4] local guest executions")
        if not self.limactl:
            self.guest = {"status": "failed", "reason": "limactl not found on PATH"}
            self.fail("guest", "limactl was not found on PATH; the Lima guest cannot be reached")
            self._sync_guest_environment()
            return
        if not self._probe_guest():
            return
        failures_before = len(self.failures)
        fixtures: dict[str, object] = {}
        for fixture in self.guest_fixtures:
            fixtures[fixture] = self.run_guest_fixture(fixture)
        self.guest["fixtures"] = fixtures
        self.guest["status"] = "ok" if len(self.failures) == failures_before else "failed"
        self._sync_guest_environment()

    def _sync_guest_environment(self) -> None:
        keys = ("status", "reason", "instance", "uname", "glibc", "qemu")
        self.environment["guest"] = {key: self.guest[key] for key in keys if key in self.guest}

    def _probe_guest(self) -> bool:
        script = "\n".join(
            [
                "uname -a",
                "echo @@@GLIBC@@@",
                "ldd --version | head -1",
                "echo @@@QEMU@@@",
                "qemu-x86_64 --version | head -1",
            ]
        )
        record = self.run_command(
            "guest",
            "guest environment",
            [str(self.limactl), "shell", self.instance, "--", "bash", "-lc", script],
            timeout=120,
            log_name="03-guest-environment.log",
        )
        base: dict[str, Any] = {
            "status": "running",
            "instance": self.instance,
            "limactl": self.limactl,
        }
        if record.returncode != 0:
            base["status"] = "failed"
            base["reason"] = "limactl shell failed; see the guest-environment log"
            self.guest = base
            self._sync_guest_environment()
            self.fail("guest", "the Lima guest preflight failed; see the log", record)
            return False
        blocks = re.split(r"@@@(?:GLIBC|QEMU)@@@", record.stdout)
        if len(blocks) != 3:
            base["status"] = "failed"
            base["reason"] = "guest environment output markers are missing"
            self.guest = base
            self._sync_guest_environment()
            self.fail("guest", "the Lima guest preflight returned unexpected output", record)
            return False
        base["uname"] = _first_line(blocks[0])
        base["glibc"] = _first_line(blocks[1])
        base["qemu"] = _first_line(blocks[2])
        self.guest = base
        self._sync_guest_environment()
        return True

    def _guest_script(self, fixture_dir: Path, candidate: Path, guest_work: str) -> str:
        runner = ROOT / "guest" / "run_cases.py"
        lines = [
            "set -eu",
            f"W={shlex.quote(guest_work)}",
            'rm -rf "$W"',
            'mkdir -p "$W/orig" "$W/cand"',
            f'cp -r {shlex.quote(str(fixture_dir))}/. "$W/orig/"',
            f'cp -r {shlex.quote(str(fixture_dir))}/. "$W/cand/"',
            f'cp {shlex.quote(str(candidate))} "$W/cand/vuln.elf"',
            f'python3 {shlex.quote(str(runner))} --fixture "$W/orig" --out "$W/original.json"',
            f'python3 {shlex.quote(str(runner))} --fixture "$W/cand" --out "$W/candidate.json"',
            'echo "ACCEPT_GUEST_RUN_OK"',
            f'echo "{MARKER_ORIGINAL}"',
            'cat "$W/original.json"',
            f'echo "{MARKER_CANDIDATE}"',
            'cat "$W/candidate.json"',
        ]
        return "\n".join(lines)

    def run_guest_fixture(self, fixture: str) -> dict[str, object]:
        """Run one fixture in the Lima guest, write its evidence and verdict."""
        fixture_dir = ROOT / "fixtures" / fixture
        artifacts_dir = self.work_dir / "demo-multiclass" / fixture / "artifacts"
        candidate = artifacts_dir / "candidate.elf"
        manifest = artifacts_dir / "edit-manifest.json"
        evidence_dir = self.out_dir / fixture
        evidence_dir.mkdir(parents=True, exist_ok=True)
        info: dict[str, object] = {"fixture": fixture, "status": "failed"}
        if not fixture_dir.is_dir():
            self.fail("guest", f"{fixture}: the fixture directory is missing")
            return info
        if not candidate.is_file() or not manifest.is_file():
            self.fail(
                "guest",
                f"{fixture}: candidate artifacts are missing "
                "(the offline demo step must run first)",
            )
            return info
        guest_work = f"/tmp/accept-local-{fixture}"
        record = self.run_command(
            "guest",
            f"guest run_cases {fixture}",
            [
                str(self.limactl),
                "shell",
                self.instance,
                "--",
                "bash",
                "-lc",
                self._guest_script(fixture_dir, candidate, guest_work),
            ],
            timeout=300,
            log_name=f"03-{fixture}-guest-run.log",
        )
        info["run_exit_code"] = record.returncode
        info["run_log"] = record.log
        if record.returncode != 0:
            self.fail(
                "guest",
                f"{fixture}: the guest run failed; full stderr is in {record.log}",
                record,
            )
            return info
        extracted = _extract_guest_json(record.stdout)
        if extracted is None:
            self.fail(
                "guest",
                f"{fixture}: guest observation markers are missing; see {record.log}",
                record,
            )
            return info
        original_text, candidate_text = extracted
        try:
            json.loads(original_text)
            candidate_document = json.loads(candidate_text)
        except json.JSONDecodeError as exc:
            self.fail(
                "guest",
                f"{fixture}: guest observation is not valid JSON ({exc}); see {record.log}",
                record,
            )
            return info
        (evidence_dir / "original.json").write_text(original_text + "\n", encoding="utf-8")
        (evidence_dir / "candidate.json").write_text(candidate_text + "\n", encoding="utf-8")
        info["observation_original_sha256"] = _sha256_file(evidence_dir / "original.json")
        info["observation_candidate_sha256"] = _sha256_file(evidence_dir / "candidate.json")
        info["guest_binary_sha256"] = (candidate_document.get("binary") or {}).get("sha256")
        verified, verdict_info = self._verify_fixture(
            fixture, fixture_dir, candidate, manifest, evidence_dir
        )
        info.update(verdict_info)
        info["status"] = "verified" if verified else str(verdict_info.get("verdict") or "failed")
        return info

    def _verify_fixture(
        self,
        fixture: str,
        fixture_dir: Path,
        candidate: Path,
        manifest: Path,
        evidence_dir: Path,
    ) -> tuple[bool, dict[str, object]]:
        verdict_path = evidence_dir / "verdict.json"
        argv = [
            self.python,
            "-m",
            "pipeline.verify.verdict",
            "--fixture-dir",
            str(fixture_dir),
            "--contract",
            str(fixture_dir / "contract.json"),
            "--cases",
            str(fixture_dir / "cases" / "cases.json"),
            "--observations",
            str(evidence_dir / "candidate.json"),
            "--manifest",
            str(manifest),
            "--original-elf",
            str(fixture_dir / "vuln.elf"),
            "--candidate-elf",
            str(candidate),
            "--out",
            str(verdict_path),
        ]
        record = self.run_command(
            "guest", f"verdict {fixture}", argv, timeout=180, log_name=f"03-{fixture}-verdict.log"
        )
        info: dict[str, object] = {
            "verdict_exit_code": record.returncode,
            "verdict_log": record.log,
        }
        document: dict[str, Any] | None = None
        if verdict_path.is_file():
            try:
                document = json.loads(verdict_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                document = None
        if document is None:
            self.fail(
                "guest",
                f"{fixture}: the verifier wrote no readable verdict.json; see {record.log}",
                record,
            )
            return False, info
        verdict_sha = _parse_verdict_sha(record.stdout)
        info["verdict"] = document.get("verdict")
        info["verdict_sha256"] = verdict_sha
        info["candidate_sha256"] = document.get("candidate_sha256") or _sha256_file(candidate)
        self.matrix.append(
            self._matrix_row(fixture, fixture, document, verdict_sha, "local-lima-guest", False)
        )
        if record.returncode != 0 or document.get("verdict") != VERIFIED:
            self.fail(
                "guest",
                f"{fixture}: verdict is {document.get('verdict')!r} "
                f"(verifier exit {record.returncode}); see {record.log}",
                record,
            )
            return False, info
        return True, info

    def _matrix_row(
        self,
        fixture: str,
        evidence_dir: str,
        document: dict[str, Any],
        verdict_sha: str | None,
        source: str,
        replayed: bool,
    ) -> dict[str, object]:
        entry = self.registry_by_id.get(fixture, {})
        criteria: dict[str, str] = {}
        for row in document.get("criteria", []):
            if isinstance(row, dict) and row.get("id") is not None:
                criteria[str(row["id"])] = str(row.get("status"))
        return {
            "fixture": fixture,
            "evidence_dir": evidence_dir,
            "defect_class": str(entry.get("defect_class", "")),
            "cwe": str(entry.get("cwe", "")),
            "verdict": document.get("verdict"),
            "criteria": criteria,
            "v_marks": _v_marks(criteria),
            "candidate_sha256": document.get("candidate_sha256"),
            "verdict_sha256": verdict_sha,
            "evidence_source": source,
            "replayed": replayed,
        }

    # -- output ------------------------------------------------------------
    def finish(self) -> None:
        """Write matrix.json, summary.json and summary.md."""
        (self.out_dir / "matrix.json").write_text(
            json.dumps(self._lead_matrix(), indent=2) + "\n", encoding="utf-8"
        )
        artifacts = self._collect_artifacts()
        summary = self._build_summary(artifacts)
        (self.out_dir / "summary.json").write_text(
            json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        (self.out_dir / "summary.md").write_text(self._render_markdown(summary), encoding="utf-8")

    def _lead_matrix(self) -> list[dict[str, object]]:
        rows: list[dict[str, object]] = []
        for row in sorted(self.matrix, key=lambda item: str(item["evidence_dir"])):
            rows.append(
                {
                    "fixture": row["evidence_dir"] if row["replayed"] else row["fixture"],
                    "verdict": row["verdict"],
                    "criteria": row["criteria"],
                    "candidate_sha256": row["candidate_sha256"],
                    "verdict_sha256": row["verdict_sha256"],
                }
            )
        return rows

    def _artifact(self, path: Path, role: str) -> dict[str, object]:
        return {
            "path": self.rel(path),
            "role": role,
            "sha256": _sha256_file(path),
            "bytes": path.stat().st_size,
        }

    def _collect_artifacts(self) -> list[dict[str, object]]:
        artifacts: list[dict[str, object]] = []
        for path in sorted(self.out_dir.rglob("*")):
            if not path.is_file():
                continue
            relative = path.relative_to(self.out_dir)
            if relative.parts and relative.parts[0] == "logs":
                continue
            if relative.as_posix() in {"summary.json", "summary.md"}:
                continue
            artifacts.append(self._artifact(path, "evidence"))
        eval_dir = self.work_dir / "eval"
        if eval_dir.is_dir():
            for path in sorted(eval_dir.glob("*")):
                if path.is_file():
                    artifacts.append(self._artifact(path, "evaluation"))
        benchmark = self.work_dir / "benchmark.json"
        if benchmark.is_file():
            artifacts.append(self._artifact(benchmark, "benchmark"))
        for fixture in self.guest_fixtures:
            artifacts_dir = self.work_dir / "demo-multiclass" / fixture / "artifacts"
            for name in ("candidate.elf", "edit-manifest.json"):
                path = artifacts_dir / name
                if path.is_file():
                    artifacts.append(self._artifact(path, "candidate"))
        return artifacts

    def _build_summary(self, artifacts: list[dict[str, object]]) -> dict[str, Any]:
        failures = self.failures
        exit_code = 1 if failures else 0
        mode = {
            "fixtures": self.selected,
            "run_all": not bool(self.args.fixtures),
            "skip_guest": self.skip_guest_requested,
            "guest_instance": self.instance,
            "out_dir": self.rel(self.out_dir),
            "logs_dir": self.rel(self.logs_dir),
        }
        guarantees = {
            "network_used": False,
            "host_elf_executed": False,
            "elf_execution": (
                "fixtures run only inside the Lima guest, after copying them to "
                "/tmp/accept-local-<fixture>"
            ),
        }
        return {
            "schema_version": 1,
            "generated_by": "scripts/accept_local.py",
            "status": "pass" if exit_code == 0 else "fail",
            "exit_code": exit_code,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_s": self.duration_s,
            "mode": mode,
            "guarantees": guarantees,
            "environment": self.environment,
            "checks": {
                "baseline": self.baseline,
                "offline": self.offline,
                "guest": self.guest,
                "g3_replay": self.replay,
            },
            "commands": [record.to_dict() for record in self.commands],
            "matrix": self.matrix,
            "matrix_columns": list(V_COLUMNS),
            "artifacts": artifacts,
            "failures": failures,
            "skips": self.skips,
            "uncovered": self._uncovered(),
            "reproduction": self._reproduction(),
        }

    def _uncovered(self) -> list[str]:
        items = [
            "stack-overflow-01 keeps its signed G3 evidence: the verdict and observations are "
            "replayed byte-for-byte, not re-executed (schema-1 gcc fixture).",
            "V5-reapply is not_run for the schema-2 fixtures; the matrix records V0-V4 and the "
            "frozen optional V5 slot.",
            "A passing verdict is scoped to the frozen contract and case set, not whole-program "
            "correctness or security (VerdictV1 limitations).",
            "No network access is used; the only guest interaction is the local Lima VM.",
            "No fixture ELF is executed on the host; execution happens only inside the guest.",
            "run_benchmark.py reads fixtures/ as it is at run time; a corpus directory added "
            "after this run is not part of these results.",
        ]
        if self.skip_guest_requested:
            items.insert(
                0,
                "Guest execution was skipped by --skip-guest: the schema-2 fixtures have no "
                "fresh verdict in this run and guest is recorded as not_run.",
            )
        if self.guest.get("status") == "failed":
            items.insert(0, "The guest chain failed; see the failures section and per-guest logs.")
        if not shutil.which("ruff"):
            items.insert(0, "ruff was not on PATH; the lint check is not covered by this run.")
        repo = self.environment.get("repo", {})
        if repo.get("dirty"):
            items.insert(
                0,
                "The working tree was dirty when the run started; the recorded commit does not "
                "fully identify the inputs.",
            )
        return items

    def _reproduction(self) -> dict[str, object]:
        repo = self.environment.get("repo", {})
        return {
            "command": f"{self.python} scripts/accept_local.py --all",
            "skip_guest_command": f"{self.python} scripts/accept_local.py --skip-guest",
            "steps": [
                f"cd {ROOT}",
                "run the command above; every step it takes is listed in commands",
                "guest fixtures are copied to /tmp/accept-local-<fixture> inside the Lima guest "
                "before guest/run_cases.py executes them",
                "no network is used and no ELF is executed on the host",
            ],
            "environment_overrides": {
                "ACCEPT_PYTHON": "host interpreter (default: the interpreter running the script)",
                "ACCEPT_LIMACTL": "limactl binary (default: limactl from PATH)",
                "ACCEPT_LIMA_INSTANCE": f"Lima instance (default: {DEFAULT_INSTANCE})",
            },
            "commit": repo.get("commit"),
            "working_tree_dirty": repo.get("dirty"),
        }

    def _guest_cell(self, guest: dict[str, Any]) -> str:
        status = str(guest.get("status", "not_run"))
        if status == "not_run":
            reason = guest.get("reason")
            return f"not_run ({_md(reason)})" if reason else "not_run"
        if status == "failed" or "uname" not in guest:
            return f"**failed** - {_md(guest.get('reason', ''))}"
        return (
            f"{_md(guest.get('uname', ''))}; glibc {_md(guest.get('glibc', ''))}; "
            f"qemu {_md(guest.get('qemu', ''))}"
        )

    def _render_markdown(self, summary: dict[str, Any]) -> str:
        env = summary["environment"]
        host = env.get("host", {})
        repo = env.get("repo", {})
        guest = env.get("guest", {})
        dirty = "dirty" if repo.get("dirty") else "clean"
        lines: list[str] = [
            "# Local acceptance replay",
            "",
            "One-command, offline replay of the local acceptance evidence. Generated by",
            f"{TICK}scripts/accept_local.py{TICK}; {TICK}summary.json{TICK} records every command,",
            f"exit code and artifact hash, and {TICK}matrix.json{TICK} keeps the compact matrix.",
            "",
            "| | |",
            "|---|---|",
            f"| Status | **{str(summary['status']).upper()}** |",
            f"| Generated at | {_md(summary['started_at'])} |",
            f"| Duration | {summary['duration_s']} s |",
            f"| Commit | {TICK}{str(repo.get('commit'))[:12]}{TICK} "
            f"({dirty}, branch {TICK}{_md(repo.get('branch') or '?')}{TICK}) |",
            f"| Host | {_md(host.get('uname', ''))} |",
            f"| Host Python | {_md(host.get('python_version', ''))} "
            f"({TICK}{_md(host.get('python_executable', ''))}{TICK}) |",
            f"| Guest | {self._guest_cell(guest)} |",
            f"| Out dir | {TICK}{_md(summary['mode']['out_dir'])}{TICK} |",
            "",
            "## Seven-class matrix",
            "",
            "Marks: P pass, F fail, - not_run or missing. Evidence is local-lima-guest",
            "(executed in the guest for this run) or replayed-signed-g3 (signed evidence",
            "copied, not re-executed).",
            "",
            "| Fixture | CWE | Class | Evidence | Verdict | V0 | V1 | V2 | V3 | V4 | V5 "
            "| Candidate SHA-256 |",
            "|---|---|---|---|---|---|---|---|---|---|---|---|",
        ]
        for row in self.matrix:
            marks = row["v_marks"]
            candidate_text = str(row.get("candidate_sha256") or "-")
            if len(candidate_text) > 16:
                candidate_cell = f"{TICK}{candidate_text[:16]}...{TICK}"
            else:
                candidate_cell = f"{TICK}{candidate_text}{TICK}"
            cells = [
                f"{TICK}{row['fixture']}{TICK}",
                _md(row.get("cwe") or ""),
                _md(row.get("defect_class") or ""),
                "replayed-signed-g3" if row["replayed"] else "local-lima-guest",
                _md(row.get("verdict") or "not_run"),
                *(marks.get(column, "-") for column in V_COLUMNS),
                candidate_cell,
            ]
            lines.append("| " + " | ".join(cells) + " |")
        if not self.matrix:
            lines.append("| - | - | - | - | not_run | - | - | - | - | - | - | - |")
        lines += [
            "",
            "Full candidate and verdict hashes are in summary.json (matrix) and matrix.json.",
            "",
            "## Check status",
            "",
            self._checks_line("baseline", summary["checks"].get("baseline", {})),
            self._offline_line(summary["checks"].get("offline", {})),
            self._guest_line(summary["checks"].get("guest", {})),
            self._replay_line(summary["checks"].get("g3_replay", {})),
            "",
            "## Commands",
            "",
            "| # | Step | Command | Exit | Duration (s) | Log |",
            "|---|---|---|---|---|---|",
        ]
        for index, record in enumerate(self.commands, start=1):
            exit_code = record.returncode
            exit_text = str(exit_code) if exit_code is not None else str(record.error or "?")
            lines.append(
                f"| {index} | {record.step} | "
                f"{TICK}{_md(_display_command(record.argv))}{TICK} | "
                f"{exit_text} | {record.duration_s:.2f} | {TICK}{_md(record.log)}{TICK} |"
            )
        lines += [
            "",
            "## Artifact hashes",
            "",
            "| Artifact | SHA-256 | Bytes | Role |",
            "|---|---|---|---|",
        ]
        for artifact in summary["artifacts"]:
            lines.append(
                f"| {TICK}{_md(artifact['path'])}{TICK} | {TICK}{artifact['sha256']}{TICK} | "
                f"{artifact['bytes']} | {artifact['role']} |"
            )
        reproduction = summary["reproduction"]
        lines += [
            "",
            "## Reproduction",
            "",
            TICK3 + "bash",
            f'cd "{ROOT}"',
            str(reproduction["command"]),
            TICK3,
            "",
        ]
        for step in reproduction["steps"]:
            lines.append(f"- {step}")
        overrides = ", ".join(
            f"{TICK}{name}{TICK}" for name in reproduction["environment_overrides"]
        )
        lines += [
            "",
            f"Environment overrides: {overrides}.",
            "",
            "## Execution guarantees",
            "",
            "- No network command or URL is used.",
            "- No fixture ELF is executed on the host; guest fixtures run only in the Lima VM",
            "  after being copied to /tmp/accept-local-<fixture>.",
            "- Every command and exit code is recorded above and in summary.json; failures",
            "  are never hidden.",
            "",
            "## Uncovered / limitations",
            "",
        ]
        for item in summary["uncovered"]:
            lines.append(f"- {item}")
        lines += ["", "## Failures", ""]
        if summary["failures"]:
            for failure in summary["failures"]:
                log = failure.get("log")
                suffix = f" (log: {TICK}{_md(log)}{TICK})" if log else ""
                lines.append(f"- **{failure.get('step')}**: {_md(failure.get('message'))}{suffix}")
        else:
            lines.append("None.")
        lines += ["", "## Skips", ""]
        if summary["skips"]:
            for skipped in summary["skips"]:
                lines.append(f"- **{skipped['step']}**: {_md(skipped['message'])}")
        else:
            lines.append("None.")
        lines.append("")
        return "\n".join(lines)

    @staticmethod
    def _checks_line(name: str, payload: dict[str, Any]) -> str:
        if not payload:
            return f"- {name}: not_run"
        parts = ", ".join(f"{TICK}{key}{TICK} = {value}" for key, value in payload.items())
        return f"- {name}: {parts}"

    @staticmethod
    def _offline_line(payload: dict[str, Any]) -> str:
        if not payload:
            return "- offline chain: not_run"
        steps = payload.get("steps", {})
        parts = ", ".join(f"{key}={value}" for key, value in steps.items())
        return f"- offline chain: **{payload.get('status')}** ({parts})"

    @staticmethod
    def _guest_line(payload: dict[str, Any]) -> str:
        if not payload:
            return "- guest: not_run"
        fixtures = payload.get("fixtures", {})
        verified = sum(1 for info in fixtures.values() if info.get("status") == "verified")
        return (
            f"- guest: **{payload.get('status')}** "
            f"({verified}/{len(fixtures)} fixtures verified)"
        )

    @staticmethod
    def _replay_line(payload: dict[str, Any]) -> str:
        if not payload:
            return "- signed G3 replay: not_run"
        return f"- signed G3 replay: **{payload.get('status')}** (not re-executed)"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="One-command, offline replay of the local acceptance evidence.",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="run every local fixture; this is the default when --fixtures is omitted",
    )
    parser.add_argument(
        "--fixtures",
        nargs="+",
        metavar="FIXTURE",
        help="only these fixtures (ids from fixtures/registry.json)",
    )
    parser.add_argument(
        "--skip-guest",
        action="store_true",
        help="run only the offline chain; guest evidence is marked not_run",
    )
    parser.add_argument(
        "--out-dir",
        default=str(DEFAULT_OUT_DIR),
        help="evidence output directory (default: %(default)s)",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="suppress progress output (failures still go to stderr)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        replay = Replay(args)
    except ReplayError as exc:
        print(f"accept_local: {exc}", file=sys.stderr)
        return 2
    return replay.run()


if __name__ == "__main__":
    raise SystemExit(main())
