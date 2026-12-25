"""Wave 6C-7: responsive layout and keyboard/focus accessibility for General Chat."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
UI = ROOT / "app" / "static" / "ui"


def test_general_chat_overlay_drawer_has_modal_focus_contract() -> None:
    source = (UI / "chat" / "chat-general.mjs").read_text(encoding="utf-8")
    for marker in (
        "matchMedia('(max-width: 1279px)')",
        "const railIsOverlay = () =>",
        "function setRailModal(active)",
        "rail.setAttribute('role', 'dialog')",
        "rail.setAttribute('aria-modal', 'true')",
        "main.inert = true",
        "main.inert = false",
        "content.inert = true",
        "content.inert = false",
        "event.key === 'Tab' && railOpen && railModal",
        "rail.querySelectorAll('a[href], button:not([disabled])')",
        "closeRail(true); return;",
        "closeRail(railIsOverlay())",
        "overlayQuery.addEventListener('change'",
        "aria-label': text('执行详情', 'Run details')",
    ):
        assert marker in source, marker
    # The rail must not be removed from the accessibility tree while hidden.
    assert "rail.inert = true;" in source
    assert "rail.setAttribute('aria-hidden', 'true')" in source


def test_responsive_breakpoints_are_consistent_and_do_not_animate_layout() -> None:
    smooth = (UI / "chat" / "smooth.css").read_text(encoding="utf-8")
    for marker in (
        "@media (min-width: 768px)",
        "@media (max-width: 1279px)",
        "@media (max-width: 767px)",
        "grid-template-columns: minmax(0, 1fr) clamp(20rem, 27vw, 22.5rem);",
        "position: fixed;",
        "transform: translate3d(-100%, 0, 0);",
        "display: block;",
        ".general-rail-scrim {",
        "transition: opacity 180ms ease;",
        "grid-template-rows: minmax(0, 1fr) auto;",
        "max-height: 42dvh;",
        "overflow-wrap: anywhere;",
        ":focus-visible",
        "@media (forced-colors: active)",
        "@media (prefers-contrast: more)",
    ):
        assert marker in smooth, marker
    # Mobile rail overrides the legacy max-width:720 rule that hid the nav.
    index = (UI / "chat" / "index.html").read_text(encoding="utf-8")
    assert index.index("chat/chat.css") < index.index("chat/smooth.css")
    assert ".general-chat .desktop-nav {" in smooth
    # The breakpoint must not tween a grid track or panel height.
    segment = smooth[smooth.index("Wave 6C-7"):]
    for forbidden in (
        "transition: grid-template-columns",
        "transition: height",
        "animation: grid",
    ):
        assert forbidden not in segment, forbidden


def test_mobile_settings_and_touch_targets() -> None:
    settings = (UI / "shared" / "settings.css").read_text(encoding="utf-8")
    for marker in (
        "@media (max-width: 767px)",
        "width: 100vw;",
        "height: 100dvh;",
        "grid-template-rows: auto minmax(0, 1fr);",
        "overflow-x: auto;",
        "min-height: 2.75rem;",
    ):
        assert marker in settings, marker
    # Existing 720px rules stay for older pages; 767px wins for the settings sheet.
    assert "@media (max-width: 720px)" in settings
    assert ".settings-dialog .settings-nav-item" in settings


def test_mobile_execution_panel_stays_visible_in_general_chat() -> None:
    smooth = (UI / "chat" / "smooth.css").read_text(encoding="utf-8")
    # glass.css hides .execution-pane below 1080px unless show-execution is set;
    # General Chat renders both panes and must override that for its own shell.
    assert ".general-chat .workspace:not(.show-execution) .execution-pane" in smooth
    assert "display: grid;" in smooth
    assert ".general-chat .workspace.general-workspace .execution-pane {" in smooth
    assert "grid-row: 2;" in smooth


def test_settings_dialog_focus_restore_and_escape_contract() -> None:
    dialog = (UI / "shared" / "settings-dialog.mjs").read_text(encoding="utf-8")
    assert "const trigger = document.activeElement;" in dialog
    assert "if (trigger?.isConnected) trigger.focus();" in dialog
    source = (UI / "chat" / "chat-general.mjs").read_text(encoding="utf-8")
    assert (
        "settingsTrigger.addEventListener('click', () => openGeneralSettings('general'));"
        in source
    )
    assert "settingsTrigger.focus();" in source
    assert "openSettings({" in source
    assert "general-settings-menu" not in source
    assert "settingsMenu" not in source
