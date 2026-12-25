"""Motion contract: tuned desktop rail push, overlay drawer and details reveal."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
UI = ROOT / "app" / "static" / "ui"


def test_rail_push_overlay_and_summary_motion_contract() -> None:
    source = (UI / "chat" / "chat-general.mjs").read_text(encoding="utf-8")
    for forbidden in (
        "shell.offsetWidth",
        "void shell.offsetWidth",
    ):
        assert forbidden not in source, forbidden
    for marker in (
        "function animateRail(opening, token)",
        "return railIsOverlay() ? 'translate3d(-100%, 0, 0)' : 'translate3d(-0.75rem, 0, 0)';",
        "const RAIL_MS = 200;",
        "const RAIL_PUSH_OPEN_MS = 460;",
        "const RAIL_PUSH_CLOSE_MS = 420;",
        "railMotion = shell.animate([",
        "getComputedStyle(shell).gridTemplateColumns",
        "if (!overlay) shell.classList.remove('rail-open');",
        "const SUMMARY_MS = 440;",
        "const SUMMARY_FADE_MS = 220;",
        "translate3d(0, 6px, 0)",
        "rail.animate([from, to]",
        "function summaryFade(target, frames, duration)",
        "function revealSummaryDetails()",
        "motionReduced()",
        "settleRailMotion()",
        "cancelSummaryMotion()",
        "if (summaryToggleBusy) return;",
        "summaryToggleBusy = true;",
        "shell.classList.add('summary-transitioning')",
        "executionPane.getBoundingClientRect().height",
        "executionPane.animate(",
        "[{height: fromHeight + 'px'}, {height: toHeight + 'px'}]",
        "gridTemplateColumns: fromColumns",
        "paddingLeft: fromScrollStyle.paddingLeft",
        "Promise.all(motions.map(motion => motion.finished.catch(() => {})))",
        "if (next) revealSummaryDetails();",
    ):
        assert marker in source, marker
    # The desktop rail column switches once via WAAPI only; CSS never runs a
    # layout transition. The details toggle restores its explicit WAAPI frame
    # tween so the compact milestone rail glides left into the detail pane.
    smooth = (UI / "chat" / "smooth.css").read_text(encoding="utf-8")
    rail_rule = (
        ".general-chat.rail-open { grid-template-columns: "
        "var(--general-rail-w) minmax(0, 1fr); }"
    )
    assert rail_rule in smooth
    assert "gridTemplateColumns" not in smooth
    for layout_transition in (
        "transition: grid-template-columns",
        "transition: height",
        "transition: width",
        "transition: all",
    ):
        assert layout_transition not in smooth, layout_transition
    general = (UI / "chat" / "general.css").read_text(encoding="utf-8")
    assert ".general-chat.summary-transitioning .general-progress-head" in general
    assert ".general-chat.summary-transitioning .general-milestones .pipeline-where" in general
    assert (
        ".general-chat.summary-transitioning .general-milestones .pipeline-status "
        "{ display: none; }"
    ) in general
    assert ".general-chat.summary-transitioning .general-run-foot" in general
    assert "transition: grid-template-columns" not in general
    assert "transition: height" not in general
    # Shared reduced-motion rules cover both OS preference and app preference.
    settings_css = (UI / "shared" / "settings.css").read_text(encoding="utf-8")
    assert "html[data-motion=\"reduce\"] *" in settings_css
    chat_css = (UI / "chat" / "chat.css").read_text(encoding="utf-8")
    assert "@media (prefers-reduced-motion: reduce)" in chat_css
    assert "@media (prefers-reduced-motion: reduce)" in settings_css


def test_motion_preference_changes_are_observable() -> None:
    script = ROOT / "tests" / "app" / "chat_general_motion_checks.mjs"
    result = subprocess.run(
        ["node", str(script), str(ROOT)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    out = json.loads(result.stdout)
    assert out["before"] is False
    assert out["afterChange"] is True
    assert out["eventKeys"] == ["motion"]
    assert out["dataset"] == "reduce"

    source = (UI / "shared" / "settings-preferences.mjs").read_text(encoding="utf-8")
    assert "systemMotion.addEventListener('change'" in source
    assert "binaryrepair:settings" in source
