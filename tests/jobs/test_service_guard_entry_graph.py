"""Service Guard entry-graph audit: AST/import graph + runtime spies.

Verifies that production S1 execution reaches s1_service.execute_s1_job only
through the public CLI, that the guard/executor edges are the only production
calls into _execute_prepared and s1_engine.apply_strategy, and that legacy,
replay, benchmark and test-only surfaces stay separate. E03 (engine primitive)
and the private _execute_s1_core/_execute_prepared boundary are recorded as
residuals: separation is by call-site audit and naming, not runtime enforcement.
"""

from __future__ import annotations

import ast
import inspect
import io
import json
import subprocess
import sys
from functools import lru_cache
from pathlib import Path
from typing import Any

import pytest

from pipeline.jobs import __main__ as jobs_cli
from pipeline.jobs import s1_service, service_guard
from pipeline.jobs.service_guard_store import SQLiteClaimStore
from pipeline.repair import s1_engine
from tests.jobs.service_guard_test_support import (
    completed_result,
    make_world,
    register_persisted_approval,
    write_persisted_task,
)

ROOT = Path(__file__).resolve().parents[2]
PRODUCTION_ROOTS = ("app", "scripts", "pipeline", "benchmark", "guest")
TARGETS = {
    "pipeline.jobs.s1_service.execute_s1_job",
    "pipeline.jobs.service_guard.execute_guarded_s1_job",
    "pipeline.jobs.s1_service._execute_s1_core",
    "pipeline.jobs.s1_service._execute_prepared",
    "pipeline.repair.s1_engine.apply_strategy",
    "pipeline.repair.legacy_s1_engine.apply_strategy",
}


@lru_cache(maxsize=1)
def _production_files() -> tuple[Path, ...]:
    files: list[Path] = []
    for base in PRODUCTION_ROOTS:
        directory = ROOT / base
        if not directory.exists():
            continue
        files.extend(
            sorted(
                path
                for path in directory.rglob("*.py")
                if "__pycache__" not in path.parts
            )
        )
    return tuple(files)


def _module_name(path: Path) -> str:
    return ".".join(path.relative_to(ROOT).with_suffix("").parts)


def _relative(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def _aliases(tree: ast.AST, module: str) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                aliases[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                parts = module.split(".")[:-1]
                if node.level > 1:
                    parts = parts[: -(node.level - 1)]
                base = ".".join(parts + ([base] if base else []))
            for alias in node.names:
                if alias.name == "*":
                    continue
                aliases[alias.asname or alias.name] = (
                    f"{base}.{alias.name}" if base else alias.name
                )
    return aliases


def _local_defs(tree: ast.Module) -> set[str]:
    return {
        node.name
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    }


def _dotted(
    node: ast.AST, aliases: dict[str, str], defs: set[str], module: str
) -> str | None:
    parts: list[str] = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        base = aliases.get(current.id)
        if base is None and current.id in defs:
            base = f"{module}.{current.id}"
        if base is None:
            return None
        return ".".join([base] + list(reversed(parts)))
    return None


def _enclosing_functions(tree: ast.AST) -> dict[int, str]:
    mapping: dict[int, str] = {}

    def visit(node: ast.AST, stack: list[str]) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(
                child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
            ):
                name = stack + [child.name]
                mapping[id(child)] = ".".join(name)
                visit(child, name)
            else:
                mapping[id(child)] = ".".join(stack)
                visit(child, stack)

    visit(tree, [])
    return mapping


@lru_cache(maxsize=1)
def _production_calls() -> dict[str, list[tuple[str, int, str]]]:
    calls: dict[str, list[tuple[str, int, str]]] = {}
    for path in _production_files():
        module = _module_name(path)
        tree = ast.parse(path.read_text(encoding="utf-8"))
        aliases = _aliases(tree, module)
        defs = _local_defs(tree)
        enclosing = _enclosing_functions(tree)
        rel = _relative(path)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                qualified = _dotted(node.func, aliases, defs, module)
                if qualified in TARGETS:
                    calls.setdefault(qualified, []).append(
                        (rel, node.lineno, enclosing.get(id(node), ""))
                    )
    return calls


@lru_cache(maxsize=256)
def _imported_modules(path: Path) -> frozenset[str]:
    module = _module_name(path)
    tree = ast.parse(path.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                parts = module.split(".")[:-1]
                if node.level > 1:
                    parts = parts[: -(node.level - 1)]
                base = ".".join(parts + ([base] if base else []))
            if base:
                imported.add(base)
            for alias in node.names:
                imported.add(f"{base}.{alias.name}" if base else alias.name)
    return frozenset(imported)


def _importers(target: str) -> set[str]:
    result: set[str] = set()
    for path in _production_files():
        modules = _imported_modules(path)
        if target in modules or any(name.startswith(target + ".") for name in modules):
            result.add(_relative(path))
    return result


def _find_function(tree: ast.Module, name: str) -> ast.FunctionDef:
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
    raise AssertionError(f"function {name} not found")


# ---------------------------------------------------------------------------
# Static AST/import graph
# ---------------------------------------------------------------------------
def _call_edges(symbol: str) -> set[tuple[str, str]]:
    items = _production_calls().get(symbol, [])
    assert items, f"expected production call edges for {symbol}"
    assert all(line > 0 for _rel, line, _fn in items)
    return {(rel, fn) for rel, _line, fn in items}


def test_static_call_graph_only_cli_guard_private_core_and_e03_edges() -> None:
    assert _call_edges("pipeline.jobs.s1_service.execute_s1_job") == {
        ("pipeline/jobs/__main__.py", "_execute_s1")
    }
    assert _call_edges("pipeline.jobs.service_guard.execute_guarded_s1_job") == {
        ("pipeline/jobs/s1_service.py", "execute_s1_job")
    }
    assert _call_edges("pipeline.jobs.s1_service._execute_prepared") == {
        ("pipeline/jobs/s1_service.py", "_execute_s1_core"),
        ("pipeline/jobs/service_guard.py", "ServiceGuard.execute"),
    }
    assert "pipeline.jobs.s1_service._execute_s1_core" not in _production_calls()
    assert _call_edges("pipeline.repair.s1_engine.apply_strategy") == {
        ("pipeline/jobs/s1_service.py", "_execute_prepared"),
        ("pipeline/repair/s1_engine.py", "main"),
    }
    # Legacy engine remains confined to the legacy CLI/engine and benchmark shim.
    assert _call_edges("pipeline.repair.legacy_s1_engine.apply_strategy") == {
        ("pipeline/repair/legacy_s1_cli.py", "main"),
        ("pipeline/repair/legacy_s1_engine.py", "main"),
    }


def test_static_private_core_and_e03_engine_primitive_are_residual() -> None:
    # _execute_s1_core is defined but never called by production code.
    assert "pipeline.jobs.s1_service._execute_s1_core" not in _production_calls()
    core = _find_function(
        ast.parse(
            (ROOT / "pipeline/jobs/s1_service.py").read_text(encoding="utf-8")
        ),
        "_execute_s1_core",
    )
    assert "Test-only/private" in (ast.get_docstring(core) or "")
    assert "service_guard" not in ast.unparse(core)
    prepared = _find_function(
        ast.parse(
            (ROOT / "pipeline/jobs/s1_service.py").read_text(encoding="utf-8")
        ),
        "_execute_prepared",
    )
    assert "executor core" in (ast.get_docstring(prepared) or "")
    # E03: the engine's own CLI entry calls apply_strategy directly with no guard.
    engine_source = (ROOT / "pipeline/repair/s1_engine.py").read_text(encoding="utf-8")
    engine_tree = ast.parse(engine_source)
    engine_main = _find_function(engine_tree, "main")
    assert "apply_strategy(" in ast.unparse(engine_main)
    assert any(
        isinstance(node, ast.If)
        and "__name__" in ast.unparse(node.test)
        and "__main__" in ast.unparse(node.test)
        for node in engine_tree.body
    )
    imported = _imported_modules(ROOT / "pipeline/repair/s1_engine.py")
    assert not any(name.startswith("pipeline.jobs") for name in imported)
    signature = inspect.signature(s1_engine.apply_strategy)
    assert set(signature.parameters) == {
        "context",
        "artifact",
        "out_dir",
        "artifact_root",
        "parameters",
        "strategy_bytes",
    }
    for forbidden in ("guard", "permit", "claim", "fencing", "approval", "intent"):
        assert not any(forbidden in name.lower() for name in signature.parameters)


def test_static_unresolved_references_do_not_expose_a_bypass() -> None:
    forbidden_names = {
        "_execute_s1_core",
        "_execute_prepared",
        "execute_s1_job",
        "execute_guarded_s1_job",
    }
    references: dict[str, set[str]] = {name: set() for name in forbidden_names}
    apply_strategy_files: set[str] = set()
    for path in _production_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        rel = _relative(path)
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and node.id in forbidden_names:
                references[node.id].add(rel)
            elif isinstance(node, ast.Attribute):
                if node.attr in forbidden_names:
                    references[node.attr].add(rel)
                if node.attr == "apply_strategy":
                    apply_strategy_files.add(rel)
    assert references["_execute_s1_core"] <= {"pipeline/jobs/s1_service.py"}
    assert references["_execute_prepared"] <= {
        "pipeline/jobs/s1_service.py",
        "pipeline/jobs/service_guard.py",
    }
    assert references["execute_s1_job"] <= {
        "pipeline/jobs/s1_service.py",
        "pipeline/jobs/__main__.py",
    }
    assert references["execute_guarded_s1_job"] <= {
        "pipeline/jobs/s1_service.py",
        "pipeline/jobs/service_guard.py",
    }
    # Attribute apply_strategy calls outside the engine/legacy/benchmark surface
    # would indicate an unresolved Apply bypass.
    allowed_apply_files = {
        "pipeline/jobs/s1_service.py",
        "benchmark/b-line/tools/run_blind_track.py",
        "benchmark/b-line/tools/run_s3_experiment.py",
        "benchmark/b-line/tools/strategy_engine.py",
    }
    assert apply_strategy_files <= allowed_apply_files, apply_strategy_files
    assert not any(
        rel.startswith(("app/", "scripts/"))
        for rel in apply_strategy_files
    )


def test_static_production_import_boundaries_and_no_bypass_flags() -> None:
    assert _importers("pipeline.repair.s1_engine") == {
        "pipeline/jobs/s1_service.py"
    }
    assert _importers("pipeline.jobs.service_guard") == {
        "pipeline/jobs/__main__.py",
        "pipeline/jobs/s1_service.py",
    }
    assert _importers("pipeline.jobs.s1_service") == {
        "pipeline/jobs/__main__.py",
        "pipeline/jobs/service_guard.py",
        "scripts/ws2d_acceptance.py",
    }
    assert _importers("pipeline.repair.legacy_s1_engine") == {
        "benchmark/b-line/tools/strategy_engine.py",
        "pipeline/repair/legacy_s1_cli.py",
    }
    # app/ and scripts/ must not import the execution engine or guard directly.
    for path in _production_files():
        rel = _relative(path)
        if rel.startswith("app/") or (
            rel.startswith("scripts/") and rel != "scripts/ws2d_acceptance.py"
        ):
            imported = _imported_modules(path)
            assert not any(
                name.startswith(
                    (
                        "pipeline.jobs.s1_service",
                        "pipeline.jobs.service_guard",
                        "pipeline.repair.s1_engine",
                    )
                )
                for name in imported
            ), (rel, imported)
    # scripts/ws2d_acceptance.py only uses s1_service.prepare_context (input
    # preparation) and invokes the public execute-s1 CLI for execution.
    acceptance = ROOT / "scripts/ws2d_acceptance.py"
    tree = ast.parse(acceptance.read_text(encoding="utf-8"))
    module = _module_name(acceptance)
    aliases = _aliases(tree, module)
    attributes: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            base = _dotted(node.value, aliases, _local_defs(tree), module)
            if base == "pipeline.jobs.s1_service":
                attributes.add(node.attr)
    assert attributes == {"prepare_context"}
    assert all(
        item[0] != "scripts/ws2d_acceptance.py"
        for items in _production_calls().values()
        for item in items
    )
    assert '"execute-s1"' in acceptance.read_text(encoding="utf-8")

    # Public wrapper constructs the default guard; no provider/store override.
    guard_source = (ROOT / "pipeline/jobs/service_guard.py").read_text(encoding="utf-8")
    guard_tree = ast.parse(guard_source)
    wrapper = _find_function(guard_tree, "execute_guarded_s1_job")
    calls = [
        node
        for node in ast.walk(wrapper)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "ServiceGuard"
    ]
    assert len(calls) == 1
    assert len(calls[0].args) == 1 and calls[0].keywords == []
    for source_name in ("service_guard.py", "s1_service.py"):
        tree = ast.parse((ROOT / "pipeline/jobs" / source_name).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr in {"environ", "getenv"}:
                raise AssertionError(
                    f"environment access in {source_name}: {ast.unparse(node)}"
                )
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "getenv"
            ):
                raise AssertionError(f"getenv call in {source_name}")
    # App replay module (guest replay of recorded artifacts) has no Apply path.
    replay = ROOT / "app/pipeline_replay.py"
    replay_imports = _imported_modules(replay)
    assert not any(name.startswith("pipeline.") for name in replay_imports)
    replay_text = replay.read_text(encoding="utf-8")
    for forbidden in ("execute_s1_job", "_execute_s1_core", "_execute_prepared", "apply_strategy"):
        assert forbidden not in replay_text
    # The inventory's E09 notes pipeline/jobs/replay.py; that module does not
    # exist at this head. Replay material is read-only guest replay (app).
    assert not (ROOT / "pipeline/jobs/replay.py").exists()


def test_static_cli_routes_execution_only_to_public_service() -> None:
    cli_path = ROOT / "pipeline/jobs/__main__.py"
    tree = ast.parse(cli_path.read_text(encoding="utf-8"))
    execute_s1 = _find_function(tree, "_execute_s1")
    body = ast.unparse(execute_s1)
    assert "s1_service.execute_s1_job(job, strategy, root=root)" in body
    for forbidden in (
        "_execute_s1_core",
        "_execute_prepared",
        "apply_strategy",
        "ServiceGuard",
        "execute_guarded_s1_job",
    ):
        assert forbidden not in body, forbidden
    module = _module_name(cli_path)
    aliases = _aliases(tree, module)
    defs = _local_defs(tree)
    called: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            qualified = _dotted(node.func, aliases, defs, module)
            if qualified:
                called.add(qualified)
    assert "pipeline.jobs.service_guard.manual_reconcile" in called
    assert "pipeline.jobs.service_guard.revoke_approval" in called
    assert "pipeline.jobs.s1_service.execute_s1_job" in called


# ---------------------------------------------------------------------------
# Runtime spies
# ---------------------------------------------------------------------------
def test_runtime_cli_execute_calls_only_public_service_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    job, descriptor, root = make_world(tmp_path)
    calls: list[str] = []

    def forbidden(name: str):
        def handler(*args: Any, **kwargs: Any) -> Any:
            calls.append(name)
            raise AssertionError(f"{name} must not be reached from this path")

        return handler

    sentinel = {"sentinel": "cli-entry-spy"}

    def execute_s1_job_spy(*args: Any, **kwargs: Any) -> Any:
        calls.append("execute_s1_job")
        return sentinel

    monkeypatch.setattr(s1_service, "execute_s1_job", execute_s1_job_spy)
    monkeypatch.setattr(
        s1_service, "_execute_s1_core", forbidden("_execute_s1_core")
    )
    monkeypatch.setattr(
        s1_service, "_execute_prepared", forbidden("_execute_prepared")
    )
    monkeypatch.setattr(
        service_guard, "execute_guarded_s1_job", forbidden("execute_guarded_s1_job")
    )
    monkeypatch.setattr(
        s1_engine, "apply_strategy", forbidden("s1_engine.apply_strategy")
    )
    payload = {"root": str(root), "job": job, "strategy_artifact": descriptor}
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    assert jobs_cli.main(["execute-s1"]) == 0
    assert json.loads(capsys.readouterr().out) == sentinel
    assert calls == ["execute_s1_job"]
    # Caller authority fields are rejected before any service boundary.
    calls.clear()
    for field, value in (
        ("approval", {"approved": True}),
        ("approved", True),
        ("trust_context", {"trusted": True}),
        ("purpose", "execute_s1"),
        ("claim_id", "clm_0123456789abcdef"),
        ("fencing_token", 1),
        ("owner_id", "caller"),
        ("revocation_epoch", 0),
        ("var_root", str(root / "var")),
    ):
        bad_payload = dict(payload, **{field: value})
        monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(bad_payload)))
        assert jobs_cli.main(["execute-s1"]) == 2
        assert json.loads(capsys.readouterr().out) == {
            "error": "caller_authority_rejected"
        }
    assert calls == []


def test_runtime_cli_authorized_path_walks_cli_guard_executor_chain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    job, descriptor, root = make_world(tmp_path)
    write_persisted_task(root, job, descriptor)
    register_persisted_approval(root, job, descriptor)
    calls: list[str] = []
    applied = {"count": 0}

    original_execute_s1_job = s1_service.execute_s1_job
    original_guarded = service_guard.execute_guarded_s1_job
    original_guard_execute = service_guard.ServiceGuard.execute

    def execute_s1_job_spy(*args: Any, **kwargs: Any) -> Any:
        calls.append("execute_s1_job")
        return original_execute_s1_job(*args, **kwargs)

    def guarded_spy(*args: Any, **kwargs: Any) -> Any:
        calls.append("execute_guarded_s1_job")
        return original_guarded(*args, **kwargs)

    def guard_execute_spy(self: Any, *args: Any, **kwargs: Any) -> Any:
        calls.append("ServiceGuard.execute")
        return original_guard_execute(self, *args, **kwargs)

    def execute_prepared_spy(
        job_arg, context, root_path, *, out_dir=None, strategy_bytes=None
    ) -> Any:
        calls.append("_execute_prepared")
        applied["count"] += 1
        return completed_result(job_arg["job_id"])

    def forbidden(name: str):
        def handler(*args: Any, **kwargs: Any) -> Any:
            calls.append(name)
            raise AssertionError(f"{name} must not be reached")

        return handler

    monkeypatch.setattr(s1_service, "execute_s1_job", execute_s1_job_spy)
    monkeypatch.setattr(service_guard, "execute_guarded_s1_job", guarded_spy)
    monkeypatch.setattr(service_guard.ServiceGuard, "execute", guard_execute_spy)
    monkeypatch.setattr(
        s1_service, "prepare_context", lambda *a, **k: {"job_id": job["job_id"]}
    )
    monkeypatch.setattr(
        s1_service, "_verify_inputs", lambda *a, **k: None
    )
    monkeypatch.setattr(s1_service, "_execute_prepared", execute_prepared_spy)
    monkeypatch.setattr(
        s1_service, "_execute_s1_core", forbidden("_execute_s1_core")
    )
    monkeypatch.setattr(
        s1_engine, "apply_strategy", forbidden("s1_engine.apply_strategy")
    )
    payload = {"root": str(root), "job": job, "strategy_artifact": descriptor}
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    assert jobs_cli.main(["execute-s1"]) == 0
    assert json.loads(capsys.readouterr().out) == completed_result(job["job_id"])
    assert calls == [
        "execute_s1_job",
        "execute_guarded_s1_job",
        "ServiceGuard.execute",
        "_execute_prepared",
    ]
    assert applied["count"] == 1
    record = SQLiteClaimStore(root).get(job["job_id"])
    assert record is not None and record["state"] == "TERMINAL"
    events = [event["event_type"] for event in SQLiteClaimStore(root).audit_events(job["job_id"])]
    assert events == [
        "approval_registered",
        "claim_acquired",
        "apply_intent_durable",
        "apply_started",
        "outcome_committed",
        "terminal",
    ]


def test_runtime_direct_execute_without_approval_reaches_guard_not_executor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    calls: list[str] = []
    original_guarded = service_guard.execute_guarded_s1_job

    def guarded_spy(*args: Any, **kwargs: Any) -> Any:
        calls.append("execute_guarded_s1_job")
        return original_guarded(*args, **kwargs)

    def forbidden(name: str):
        def handler(*args: Any, **kwargs: Any) -> Any:
            calls.append(name)
            raise AssertionError(f"{name} must not be reached")

        return handler

    monkeypatch.setattr(service_guard, "execute_guarded_s1_job", guarded_spy)
    monkeypatch.setattr(
        s1_service, "_execute_s1_core", forbidden("_execute_s1_core")
    )
    monkeypatch.setattr(
        s1_service, "_execute_prepared", forbidden("_execute_prepared")
    )
    monkeypatch.setattr(
        s1_engine, "apply_strategy", forbidden("s1_engine.apply_strategy")
    )
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        s1_service.execute_s1_job(job, descriptor, root=root)
    assert exc.value.code == "authorization_required"
    assert calls == ["execute_guarded_s1_job"]


def test_runtime_env_flags_do_not_disable_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    for key in (
        "SERVICE_GUARD_DISABLE",
        "JOBS_GUARD_BYPASS",
        "BDRE_GUARD_BYPASS",
        "EXECUTE_S1_NO_GUARD",
        "SKIP_SERVICE_GUARD",
        "SERVICE_GUARD_ENABLED",
    ):
        monkeypatch.setenv(key, "1")
    applied: list[int] = []
    monkeypatch.setattr(
        s1_service,
        "_execute_prepared",
        lambda *a, **k: applied.append(1) or completed_result(job["job_id"]),
    )
    monkeypatch.setattr(
        s1_engine,
        "apply_strategy",
        lambda *a, **k: applied.append(2) or {"status": "applied"},
    )
    with pytest.raises(service_guard.GuardAuthorizationError) as exc:
        s1_service.execute_s1_job(job, descriptor, root=root)
    assert exc.value.code == "authorization_required"
    assert applied == []


def test_runtime_executor_boundary_reaches_s1_engine_apply_strategy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job, descriptor, root = make_world(tmp_path)
    context = s1_service.prepare_context(job, descriptor, root=root)
    calls: list[str] = []

    def engine_spy(*args: Any, **kwargs: Any) -> Any:
        calls.append("s1_engine.apply_strategy")
        raise RuntimeError("stop before real engine work")

    monkeypatch.setattr(s1_engine, "apply_strategy", engine_spy)
    result = s1_service._execute_prepared(job, context, root)
    assert calls == ["s1_engine.apply_strategy"]
    assert result["execution"]["status"] == "failed"
    assert result["verdict_reason_codes"] == ["strategy_failed"]


def test_runtime_private_core_and_engine_primitive_are_unguarded_residual(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Residual E03/test-only boundary: these private primitives bypass the guard.

    _execute_s1_core is documented private/test-only and has no production
    caller (static graph above); s1_engine.apply_strategy is the repair-module
    primitive and its CLI calls it directly. Separation is by call-site audit
    and naming, not by an engine-issued permit or runtime enforcement.
    """
    job, descriptor, root = make_world(tmp_path)
    applied: list[int] = []
    monkeypatch.setattr(
        s1_service, "prepare_context", lambda *a, **k: {"job_id": job["job_id"]}
    )
    monkeypatch.setattr(s1_service, "_verify_inputs", lambda *a, **k: None)

    def execute_prepared_spy(
        job_arg, context, root_path, *, out_dir=None, strategy_bytes=None
    ) -> Any:
        applied.append(1)
        return completed_result(job_arg["job_id"])

    monkeypatch.setattr(s1_service, "_execute_prepared", execute_prepared_spy)
    result = s1_service._execute_s1_core(job, descriptor, root=root)
    assert result == completed_result(job["job_id"])
    assert applied == [1]
    store = SQLiteClaimStore(root)
    assert store.get(job["job_id"]) is None
    assert store.audit_events(job["job_id"]) == []
    # The engine primitive has no guard/permit parameter and does not import jobs.
    assert "guard" not in inspect.signature(s1_engine.apply_strategy).parameters
    imported = _imported_modules(ROOT / "pipeline/repair/s1_engine.py")
    assert not any(name.startswith("pipeline.jobs") for name in imported)


def test_runtime_import_isolation_legacy_replay_benchmark_and_cli() -> None:
    script = (
        "import sys;"
        "import app.pipeline_replay;"
        "assert 'pipeline.jobs.s1_service' not in sys.modules;"
        "assert 'pipeline.repair.s1_engine' not in sys.modules;"
        "assert 'pipeline.jobs.service_guard' not in sys.modules;"
        "import pipeline.jobs.__main__;"
        "assert 'pipeline.repair.s1_engine' not in sys.modules;"
        "assert 'pipeline.jobs.service_guard' not in sys.modules;"
        "assert 'pipeline.jobs.s1_service' not in sys.modules;"
        "import pipeline.repair.legacy_s1_cli;"
        "assert 'pipeline.repair.s1_engine' not in sys.modules;"
        "assert 'pipeline.jobs.service_guard' not in sys.modules;"
        "assert 'pipeline.jobs.s1_service' not in sys.modules;"
        "sys.path.insert(0, 'benchmark/b-line/tools');"
        "import strategy_engine;"
        "assert 'pipeline.repair.s1_engine' not in sys.modules;"
        "assert strategy_engine.apply_strategy.__module__ == "
        "'pipeline.repair.legacy_s1_engine';"
        "import pipeline.repair.s1_engine as s1e;"
        "assert s1e.apply_strategy.__module__ == 'pipeline.repair.s1_engine';"
        "assert 'pipeline.jobs.service_guard' not in sys.modules;"
        "assert 'pipeline.jobs.s1_service' not in sys.modules;"
    )
    process = subprocess.run(
        [sys.executable, "-c", script],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert process.returncode == 0, process.stderr[-2000:]
