"""Fail-closed routing tests for the M2 #418 successor (#418 / #462).

Default Chat stays on the general S1 path. Only the explicit
`?mode=legacy` compatibility route or a workspace 409 with
`detail.code === "legacy_demo_route_separate"` may select/import the legacy
engine. `preview=1` is not a legacy selector: it is not consulted by routing,
and the current strict fail-closed default is that `/ui/chat/?preview=1` loads
general Chat without importing the legacy engine. The legacy synthetic preview
remains reachable only behind the explicit `?mode=legacy&preview=1` route.
M1 Option A decision (comment 8024302612, 2026-12-24): a valid 409
`legacy_demo_route_separate` fallback strips `preview` from the URL/fallback
state and sets `mode=legacy`, so `preview=1` cannot persist as an implicit
legacy selector; see docs/gui/unified-workspaces.md.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PROBE = ROOT / "tests" / "app" / "gui_routing_probe.mjs"
BOOT = ROOT / "app" / "static" / "ui" / "chat" / "chat-boot.mjs"
UI = ROOT / "app" / "static" / "ui"
LEGACY_ENGINE_MODULES = {
    "chat-app.mjs",
    "chat-task.mjs",
    "chat-stream.mjs",
    "route-activity.mjs",
    "chat-live.mjs",
}
REQUIRED_PROBE_CASES = (
    "200 general",
    "409 legacy marker",
    "409 plain conflict",
    "409 wrong marker location",
    "409 detail not object",
    "409 invalid json",
    "302 redirect",
    "400 bad request",
    "401 auth",
    "403 auth",
    "404 not found",
    "429 rate limit",
    "500 server",
    "502 gateway",
    "503 unavailable",
    "job timeout",
    "session not ok",
    "session timeout",
    "preview=1 alone is not legacy",
    "preview=1 + 200 general",
    "preview=1 + 409 plain conflict",
    "preview=1 + 409 invalid json",
    "preview=1 + 404",
    "preview=1 + 500",
    "preview=1 + job timeout",
    "preview=1 + session not ok",
    "preview=1 + 409 legacy marker routes only by marker",
    "mode=legacy+preview=1 is explicit legacy only",
    "legacy fallback strips preview=1 from fallback search",
    "legacy fallback sets mode=legacy",
    "legacy fallback preserves job id",
    "legacy fallback replaceState URL",
    "legacy fallback replaceState has no preview",
    "mode=general + 409 marker stays general",
)


@pytest.mark.skipif(shutil.which("node") is None, reason="node not available")
def test_fail_closed_routing_matrix() -> None:
    proc = subprocess.run(
        ["node", str(PROBE), str(BOOT)],
        cwd=str(ROOT), capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    payload = json.loads(proc.stdout.strip().splitlines()[-1])
    assert payload["failed"] == 0, payload
    assert payload["total"] == 67, payload
    assert all(item["pass"] for item in payload["results"])
    names = {item["name"] for item in payload["results"]}
    for required in REQUIRED_PROBE_CASES:
        assert required in names, required


def _specifiers(path: Path) -> set[str]:
    source = path.read_text(encoding="utf-8")
    found = set(re.findall(r"""from\s+['"]([^'"]+)['"]""", source))
    found.update(re.findall(r"""import\s*\(\s*['"]([^'"]+)['"]\s*\)""", source))
    found.update(re.findall(r"""import\s+['"]([^'"]+)['"]""", source))
    return found


def _module_path(from_path: Path, specifier: str) -> Path | None:
    if not specifier.startswith("."):
        return None
    clean = specifier.split("?", 1)[0]
    return (from_path.parent / clean).resolve()


def _static_import_closure(entry: Path) -> set[Path]:
    seen: set[Path] = set()
    stack = [entry.resolve()]
    while stack:
        current = stack.pop()
        if current in seen or not current.is_file():
            continue
        seen.add(current)
        for specifier in _specifiers(current):
            target = _module_path(current, specifier)
            if target is not None and target not in seen:
                stack.append(target)
    return seen


def _block_end(source: str, open_index: int) -> int:
    depth = 0
    for index in range(open_index, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return index
    raise AssertionError("unbalanced block")


def test_general_chat_import_closure_has_no_legacy_engine() -> None:
    boot = BOOT.read_text(encoding="utf-8")
    # Legacy engine modules and styles are imported only inside the explicit
    # legacy branch; the default branch imports only chat-general.mjs.
    if_index = boot.index("if (legacy) {")
    block_end = _block_end(boot, boot.index("{", if_index))
    for marker in ("import('./chat-app.mjs", "import('./route-activity.mjs"):
        position = boot.index(marker)
        assert if_index < position < block_end, marker
        assert boot.count(marker) == 1, marker
    assert boot.count("import('./chat-general.mjs") == 1
    assert boot.index("import('./chat-general.mjs") > block_end

    # preview is not consulted by routing; only mode=legacy selects legacy.
    assert "params.get('preview')" not in boot
    selector = re.search(r"function isLegacyRequest\(\) \{(?P<body>.*?)\n\}", boot, re.S)
    assert selector is not None
    assert "return params.get('mode') === 'legacy';" in selector.group("body")

    # M1 Option A fail-closed URL cleanup: only the valid-409 fallback helper
    # deletes preview and rewrites the URL; it is called only in the fallback block.
    assert boot.count("params.delete('preview')") == 1
    cleanup = re.search(
        r"function applyLegacyFallbackSearch\(\) \{(?P<body>.*?)\n\}", boot, re.S
    )
    assert cleanup is not None
    assert "params.delete('preview')" in cleanup.group("body")
    assert "params.set('mode', 'legacy')" in cleanup.group("body")
    assert "history.replaceState(null, '', location.pathname + '?' + search);" in cleanup.group(
        "body"
    )
    fallback = re.search(
        r"if \(!legacy && await resolveLegacyJob\(\)\) \{(?P<body>.*?)\n  \}", boot, re.S
    )
    assert fallback is not None
    assert "applyLegacyFallbackSearch();" in fallback.group("body")
    assert boot.count("applyLegacyFallbackSearch();") == 1

    # resolveLegacyJob fail-closed conditions are present in source.
    assert "if (!session.ok) return false;" in boot
    assert "if (response.status !== 409) return false;" in boot
    assert "const LEGACY_ROUTE_MARKER = ['legacy', 'demo', 'route', 'separate'].join('_');" in boot
    assert "payload.detail.code === LEGACY_ROUTE_MARKER" in boot
    # #460 legacy isolation matrix: the marker literal must stay out of app/static.
    assert "legacy_demo_route_separate" not in boot
    assert "params.get('mode') === 'general'" in boot

    # Default HTML does not statically load the legacy engine.
    html = (UI / "chat" / "index.html").read_text(encoding="utf-8")
    assert "chat-boot.mjs" in html
    assert "chat-app.mjs" not in html
    assert "route-activity.mjs" not in html
    assert "chat-task.mjs" not in html

    # Everything reachable from the general Chat entry at import time is free
    # of legacy engine modules and legacy execution callsites.
    closure = _static_import_closure(UI / "chat" / "chat-general.mjs")
    assert UI / "chat" / "chat-general.mjs" in closure
    assert UI / "workspaces" / "workspaces.mjs" in closure
    names = {path.name for path in closure}
    assert not (names & LEGACY_ENGINE_MODULES), sorted(names & LEGACY_ENGINE_MODULES)
    for path in closure:
        text = path.read_text(encoding="utf-8")
        assert "/api/pipeline/live" not in text, path
        assert "gui_live_repair" not in text, path
