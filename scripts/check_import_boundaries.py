#!/usr/bin/env python3
"""Check Python imports of changed production files against modules.json.

The module registry declares module ownership and the allowed dependency
direction (may_depend_on). check_modules.py enforces file ownership and PR
labels; this script enforces the import graph for production Python files
changed by the PR.

Rules:
  * Only production Python files changed by the PR are checked. Files under
    tests/ are verification code and are exempt from dependency-direction
    enforcement (file ownership is still checked by check_modules.py).
  * Imports inside the same module are allowed.
  * Imports into another module are allowed only when the target module is
    listed in the source module's may_depend_on.
  * Imports of the Python standard library / third-party packages are ignored.
  * A PR carrying the module:integration label is an explicit cross-module
    acceptance harness exception; dependency-direction checks are skipped.
  * The declared dependency graph must be acyclic.

Usage:
    python scripts/check_import_boundaries.py --base origin/main
    python scripts/check_import_boundaries.py --base origin/main --labels "module:infra,type:feat"
    python scripts/check_import_boundaries.py --files scripts/evidence_release.py

Exit codes:
    0  no undeclared import boundary violations
    1  an import boundary violation or invalid input
    2  modules.json or its dependency graph is invalid
"""

from __future__ import annotations

import argparse
import ast
import json
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.module_registry import (  # noqa: E402
    Registry,
    changed_files,
    is_ignored,
    load_registry,
    match_path,
    normalize_path,
    validate_registry,
)


@dataclass(frozen=True)
class ImportRef:
    """One import reference found in a Python source file."""

    line: int
    name: str


class ImportResolver:
    """Map a dotted Python import name to a module id from modules.json."""

    def __init__(self, root: Path, registry: Registry) -> None:
        self.root = root
        self.registry = registry
        self._owners = self._build_owner_map()

    def _build_owner_map(self) -> dict[str, str]:
        owners: dict[str, str] = {}
        for module in self.registry.modules:
            for rule in module.paths:
                normalized = normalize_path(rule)
                if not normalized.endswith("/") or normalized.startswith("."):
                    continue
                dotted = normalized.rstrip("/").replace("/", ".")
                if dotted:
                    owners.setdefault(dotted, module.id)

        for path in sorted(self.root.rglob("*.py")):
            rel = path.relative_to(self.root).as_posix()
            if is_ignored(rel, self.registry):
                continue
            if any(part.startswith(".") for part in Path(rel).parts):
                continue
            module = match_path(rel, self.registry)
            if module is None:
                continue
            dotted = rel[:-3].replace("/", ".")
            if dotted.endswith(".__init__"):
                dotted = dotted[: -len(".__init__")]
            owners.setdefault(dotted, module.id)
        return owners

    def resolve(self, name: str) -> str | None:
        """Resolve an import name to a module id, or None for external imports."""

        if not name:
            return None
        if name in self._owners:
            return self._owners[name]
        parts = name.split(".")
        for index in range(len(parts) - 1, 0, -1):
            key = ".".join(parts[:index])
            if key in self._owners:
                return self._owners[key]
        return None


def collect_imports(tree: ast.AST, rel_path: str) -> list[ImportRef]:
    """Collect absolute and relative import references from an AST."""

    refs: list[ImportRef] = []
    package_parts = list(Path(rel_path).with_suffix("").parts)[:-1]

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                refs.append(ImportRef(node.lineno, alias.name))
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                up = node.level - 1
                if up > len(package_parts):
                    continue
                prefix = package_parts[: len(package_parts) - up] if up else package_parts
                parts = prefix + (base.split(".") if base else [])
                base = ".".join(part for part in parts if part)
            if base:
                refs.append(ImportRef(node.lineno, base))
            for alias in node.names:
                if alias.name == "*":
                    continue
                refs.append(ImportRef(node.lineno, f"{base}.{alias.name}" if base else alias.name))
    return refs


def dependency_cycles(registry: Registry) -> list[str]:
    """Return one textual path for each dependency cycle found in the registry."""

    graph = {module.id: list(module.may_depend_on) for module in registry.modules}
    state: dict[str, int] = {}
    stack: list[str] = []
    cycles: list[str] = []

    def visit(node: str) -> None:
        state[node] = 1
        stack.append(node)
        for dependency in graph.get(node, []):
            if state.get(dependency, 0) == 0:
                visit(dependency)
            elif state.get(dependency) == 1:
                start = stack.index(dependency)
                cycles.append(" -> ".join(stack[start:] + [dependency]))
        stack.pop()
        state[node] = 2

    for node in graph:
        if state.get(node, 0) == 0:
            visit(node)
    return cycles


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default="origin/main", help="git ref to diff against")
    parser.add_argument(
        "--files",
        nargs="*",
        default=None,
        help="explicit file list; skips git diff (used by tests)",
    )
    parser.add_argument(
        "--labels",
        default=None,
        help="comma-separated PR labels; exactly one module:<id> label is expected",
    )
    parser.add_argument("--registry", default=None, help="path to modules.json")
    parser.add_argument("--root", default=None, help="repository root")
    parser.add_argument("--json", action="store_true", help="emit a machine-readable report")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    root = Path(args.root).resolve() if args.root else ROOT
    registry_path = Path(args.registry).resolve() if args.registry else root / "modules.json"
    registry = load_registry(registry_path)

    structural = validate_registry(registry)
    if structural:
        for error in structural:
            print(f"invalid modules.json: {error}", file=sys.stderr)
        return 2
    cycles = dependency_cycles(registry)
    if cycles:
        for cycle in cycles:
            print(f"invalid modules.json dependency cycle: {cycle}", file=sys.stderr)
        return 2

    if args.files is None:
        try:
            files = changed_files(args.base, root)
        except RuntimeError as exc:
            print(f"git diff failed: {exc}", file=sys.stderr)
            return 1
    else:
        files = list(args.files)
    files = [normalize_path(path) for path in files if not is_ignored(path, registry)]

    declared: str | None = None
    if args.labels is not None:
        prefix = registry.module_label_prefix
        module_labels = [
            label.strip()
            for label in args.labels.split(",")
            if label.strip().startswith(prefix)
        ]
        if len(module_labels) != 1:
            print(
                f"exactly one {prefix}<id> label is required; "
                f"found {module_labels or 'none'}",
                file=sys.stderr,
            )
            return 1
        declared = module_labels[0][len(prefix) :]
        if declared == "integration":
            print(
                "declared module: integration "
                "(cross-module acceptance harness; import boundary check skipped)"
            )
            return 0
        if declared not in {module.id for module in registry.modules}:
            print(f"unknown module label: {module_labels[0]}", file=sys.stderr)
            return 1

    python_files = [path for path in files if path.endswith(".py")]
    if not python_files:
        print("no changed Python files to check")
        return 0

    resolver = ImportResolver(root, registry)
    errors: list[str] = []
    rows: list[dict[str, object]] = []
    skipped_tests: list[str] = []

    for rel in python_files:
        module = match_path(rel, registry)
        if module is None:
            errors.append(f"unowned Python file: {rel} (add it to a module in modules.json)")
            continue
        if rel.startswith("tests/"):
            skipped_tests.append(rel)
            continue
        if declared is not None and module.id != declared:
            errors.append(f"outside module {declared}: {rel} -> {module.id}")
            continue
        path = root / rel
        if not path.is_file():
            errors.append(f"missing Python file: {rel}")
            continue
        try:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=rel)
        except (OSError, SyntaxError) as exc:
            errors.append(f"{rel}: cannot parse Python source: {exc}")
            continue

        allowed = set(module.may_depend_on)
        allowed_edges: set[str] = set()
        violations: dict[tuple[int, str], ImportRef] = {}
        for ref in collect_imports(tree, rel):
            target = resolver.resolve(ref.name)
            if target is None or target == module.id:
                continue
            if target in allowed:
                allowed_edges.add(target)
                continue
            key = (ref.line, target)
            if key in violations:
                continue
            violations[key] = ref
            errors.append(
                f"{rel}:{ref.line}: import {ref.name} resolves to module:{target}, "
                f"but module:{module.id} may_depend_on={sorted(allowed)}"
            )
        rows.append(
            {
                "file": rel,
                "module": module.id,
                "allowed_targets": sorted(allowed_edges),
                "violations": [
                    {"line": ref.line, "import": ref.name, "target": target}
                    for (line, target), ref in sorted(violations.items())
                ],
            }
        )

    if args.json:
        print(
            json.dumps(
                {
                    "base": args.base,
                    "declared_module": declared,
                    "files": rows,
                    "exempt_tests": skipped_tests,
                    "errors": errors,
                },
                indent=2,
                sort_keys=True,
            )
        )
    else:
        for row in rows:
            targets = row["allowed_targets"]
            assert isinstance(targets, list)
            if targets:
                print(f"{row['file']}: allowed cross-module imports -> {', '.join(targets)}")
            else:
                print(f"{row['file']}: no cross-module imports")
        if skipped_tests:
            print(f"exempt test files: {len(skipped_tests)}")
        if errors:
            print()
            for error in errors:
                print(f"ERROR: {error}", file=sys.stderr)
        else:
            print("OK: every changed production Python import respects may_depend_on")

    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
