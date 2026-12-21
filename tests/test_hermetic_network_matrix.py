"""Wave 6D-3F network matrix/trace parser tests (module:infra)."""

from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNNER_PATH = ROOT / "scripts" / "hermetic_replay.py"
GUARD_PATH = ROOT / "scripts" / "hermetic_replay_guard.py"


def _load_runner():
    spec = importlib.util.spec_from_file_location("hermetic_replay_netmatrix", RUNNER_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _load_guard():
    spec = importlib.util.spec_from_file_location("hermetic_guard_matrix_test", GUARD_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


runner = _load_runner()
guard = _load_guard()


def test_trace_parser_handles_signals_unfinished_and_resumed(tmp_path: Path) -> None:
    trace = tmp_path / "trace.log"
    trace.write_text(
        "100 socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) = 3\n"
        "100 connect(3, {sa_family=AF_INET}, 16 <unfinished ...>\n"
        "101 connect(4, {sa_family=AF_INET}, 16) = 0\n"
        "100 <... connect resumed>) = 0\n"
        "100 --- SIGCHLD {si_signo=SIGCHLD, si_code=CLD_EXITED} ---\n"
        "101 +++ exited with 0 +++\n"
        "100 +++ exited with 0 +++\n",
        encoding="utf-8",
    )
    parsed = runner._trace_parse(trace, "strace -- version 6.8")
    assert parsed["status"] == "ok"
    assert parsed["parser_errors"] == 0
    assert parsed["network_syscall_count"] == 2
    assert parsed["strace_version"] == "strace -- version 6.8"


def test_trace_parser_rejects_unknown_version_and_truncation(tmp_path: Path) -> None:
    trace = tmp_path / "trace.log"
    trace.write_text("100 connect(3, {sa_family=AF_INET}, 16) = 0\n", encoding="utf-8")
    unknown = runner._trace_parse(trace, "not-a-tracer 1.0")
    assert unknown["status"] == "unknown_version"
    assert unknown["network_syscall_count"] is None
    assert unknown["parser_errors"] >= 1
    truncated = runner._trace_parse(trace, "strace -- version 6.8")
    assert truncated["status"] == "invalid"
    assert truncated["network_syscall_count"] is None
    assert truncated["parser_errors"] >= 1


def test_guard_recognizes_ipv6_loopback_strings() -> None:
    assert guard._is_loopback("::1") is True
    assert guard._is_loopback(("::1", 0, 0, 0)) is True
    assert guard._is_loopback("http://[::1]:8080/control") is True
    assert guard._is_loopback("192.0.2.1") is False


def test_network_matrix_declares_required_classes_and_modes() -> None:
    assert "native_c" in runner.STRICT_REQUIRED_CLASSES
    assert "curl_child" in runner.STRICT_REQUIRED_CLASSES
    assert "python_tcp_v6" in runner.STRICT_REQUIRED_CLASSES
    assert "python_udp_v6" in runner.STRICT_REQUIRED_CLASSES
    assert "dns_local_query" in runner.STRICT_REQUIRED_CLASSES
    assert "dns_local" not in runner.STRICT_REQUIRED_CLASSES
    assert runner._strict_requirements("native_c") == [
        "observer_reached_endpoint",
        "isolation_blocked_endpoint",
        "OS_syscall_observed",
    ]
    assert "guard_observed_attempt" in runner._strict_requirements("python_tcp_v4")
