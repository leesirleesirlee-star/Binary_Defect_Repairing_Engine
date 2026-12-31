#!/usr/bin/env python3
"""P2-5 WS8 docs link/index hygiene checker.

Validates relative Markdown links in the root docs and all docs/**/*.md, plus the
current-authority plan pointers in docs/README.md. It never edits files and never
replaces the evidence-index validator; it fails closed on broken relative links,
missing required authority plan documents, or missing authority links.
"""

from __future__ import annotations

import argparse
import re
import sys
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ROOT_DOC_NAMES = ("README.md", "START-HERE.md", "AGENTS.md", "CONTRIBUTING.md")
REQUIRED_AUTHORITY_PLANS = (
    "docs/plan/34-generality-delivery-plan.md",
    "docs/plan/35-evidence-ledger.md",
    "docs/plan/36-legacy-api-compatibility-boundary.md",
    "docs/plan/37-project-closeout-execution-backlog.md",
)
_LINK = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")


def _strip_fenced_code(text: str) -> str:
    kept: list[str] = []
    in_fence = False
    for line in text.splitlines():
        if line.strip().startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence:
            kept.append(line)
    return "\n".join(kept)


def _normalise_target(raw: str) -> str | None:
    value = raw.strip()
    if value.startswith("<") and ">" in value:
        value = value[1 : value.index(">")]
    else:
        value = value.split()[0] if value.split() else ""
    if not value or value.startswith(("#", "http://", "https://", "mailto:", "tel:")):
        return None
    if "*" in value or "{" in value:
        return None
    target = value.split("#", 1)[0]
    if not target:
        return None
    return urllib.parse.unquote(target)


def _doc_files(root: Path) -> list[Path]:
    docs: list[Path] = []
    for name in ROOT_DOC_NAMES:
        candidate = root / name
        if candidate.is_file():
            docs.append(candidate)
    docs_dir = root / "docs"
    if docs_dir.is_dir():
        docs.extend(sorted(docs_dir.rglob("*.md")))
    return docs


def check_docs_links(root: Path) -> tuple[list[dict[str, str]], dict[str, int]]:
    """Return (errors, stats); errors are dicts with code/doc/target."""

    errors: list[dict[str, str]] = []
    files = _doc_files(root)
    links_checked = 0
    for doc in files:
        try:
            text = doc.read_text(encoding="utf-8")
        except OSError as exc:
            errors.append({"code": "unreadable_doc", "doc": str(doc), "target": str(exc)})
            continue
        rel_doc = doc.relative_to(root).as_posix()
        for match in _LINK.finditer(_strip_fenced_code(text)):
            target = _normalise_target(match.group(1))
            if target is None:
                continue
            links_checked += 1
            resolved = (doc.parent / target).resolve()
            if not resolved.exists():
                errors.append(
                    {"code": "broken_link", "doc": rel_doc, "target": match.group(1).strip()}
                )

    authority_errors, authority_stats = _check_authority_plans(root)
    errors.extend(authority_errors)
    stats = {"docs": len(files), "relative_links": links_checked, **authority_stats}
    return errors, stats


def _check_authority_plans(root: Path) -> tuple[list[dict[str, str]], dict[str, int]]:
    errors: list[dict[str, str]] = []
    docs_readme = root / "docs" / "README.md"
    if not docs_readme.is_file():
        return (
            [
                {
                    "code": "missing_authority_index",
                    "doc": "docs/README.md",
                    "target": "docs/README.md",
                }
            ],
            {"authority_links": 0},
        )
    text = docs_readme.read_text(encoding="utf-8")
    linked: set[str] = set()
    for match in _LINK.finditer(_strip_fenced_code(text)):
        target = _normalise_target(match.group(1))
        if target is None:
            continue
        linked.add((docs_readme.parent / target).resolve().relative_to(root.resolve()).as_posix())
    count = 0
    for required in REQUIRED_AUTHORITY_PLANS:
        if not (root / required).is_file():
            errors.append(
                {"code": "missing_authority_plan", "doc": "docs/README.md", "target": required}
            )
            continue
        if required not in linked:
            errors.append(
                {"code": "missing_authority_link", "doc": "docs/README.md", "target": required}
            )
            continue
        count += 1
    return errors, {"authority_links": count}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check docs relative links and authority plan index"
    )
    parser.add_argument("--root", default=str(ROOT))
    args = parser.parse_args(argv)
    root = Path(args.root)
    errors, stats = check_docs_links(root)
    if errors:
        for error in errors:
            print(f"ERROR {error['code']}: {error['doc']} -> {error['target']}", file=sys.stderr)
        print(f"FAILED: {len(errors)} docs hygiene error(s)", file=sys.stderr)
        return 1
    print(
        f"OK: {stats['docs']} docs, {stats['relative_links']} relative links, "
        f"{stats['authority_links']} authority plan links"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
