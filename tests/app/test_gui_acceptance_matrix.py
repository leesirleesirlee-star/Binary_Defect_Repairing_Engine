"""Wave 6C-9: GUI acceptance matrix and its deterministic gates."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
UI = ROOT / "app" / "static" / "ui"


def test_acceptance_matrix_document_covers_all_categories_and_widths() -> None:
    doc = (ROOT / "docs" / "gui" / "gui-acceptance-matrix.md").read_text(encoding="utf-8")
    for category in (
        "Settings", "Responsive", "Accessibility", "Motion",
        "State", "Rendering", "Safety UI", "Error UI",
    ):
        assert category in doc, category
    for width in ("360", "390", "430", "768", "900", "1080", "1280", "1440", "1920"):
        assert width in doc, width
    assert "NOT_MEASURED" in doc
    assert "synthetic" in doc.lower() or "合成" in doc


def test_settings_module_is_a_single_shared_instance() -> None:
    general = (UI / "chat" / "chat-general.mjs").read_text(encoding="utf-8")
    dialog = (UI / "shared" / "settings-dialog.mjs").read_text(encoding="utf-8")
    settings_version = "settings-preferences.mjs?v=20261125c"
    assert settings_version in general
    assert settings_version in dialog
    # The menu wrote through settings-dialog while chat-general read another
    # module instance when their query versions differed; the browser probe
    # caught Enter still submitting and Motion reduce not reaching JS.
    flyout = (UI / "shared" / "settings-flyout.mjs").read_text(encoding="utf-8")
    assert settings_version in flyout
    assert "content.inert = true" in general
    assert "content.inert = false" in general


def test_wave_6c5_to_6c9_deliverables_exist() -> None:
    for relative in (
        "app/static/ui/chat/composer-keys.mjs",
        "app/static/ui/chat/scroll-follow.mjs",
        "app/static/ui/chat/transcript-store.mjs",
        "app/static/ui/workspaces/view-request-gate.mjs",
        "tests/app/test_chat_general_settings.py",
        "tests/app/test_chat_general_motion.py",
        "tests/app/test_chat_general_accessibility.py",
        "tests/app/test_gui_state_rendering.py",
        "tests/app/gui_browser_probe.py",
        "docs/gui/settings-parity.md",
        "docs/gui/gui-motion.md",
        "docs/gui/gui-responsive-accessibility.md",
        "docs/gui/gui-state-rendering.md",
        "docs/gui/gui-acceptance-matrix.md",
    ):
        assert (ROOT / relative).is_file(), relative


def test_browser_probe_is_optional_and_reports_not_measured() -> None:
    probe = ROOT / "tests" / "app" / "gui_browser_probe.py"
    text = probe.read_text(encoding="utf-8")
    # The file is not named test_*, so pytest never auto-collects it and CI
    # does not require Chrome; locally it records real browser evidence.
    assert not probe.name.startswith("test_")
    for marker in (
        "NOT_MEASURED",
        "websocket-client",
        "--metrics-only",
        "--cpu-throttle",
        "Tracing.start",
        "Performance.enable",
        "PerformanceObserver",
        "Emulation.setDeviceMetricsOverride",
        "JOB-A", "JOB-B", "JOB-C", "JOB-D",
    ):
        assert marker in text, marker
    for width in (360, 390, 430, 768, 900, 1080, 1280, 1440, 1920):
        assert str(width) in text


def test_safety_and_error_ui_contracts_are_not_weakened() -> None:
    general = (UI / "chat" / "chat-general.mjs").read_text(encoding="utf-8")
    workspaces = (UI / "workspaces" / "workspaces.mjs").read_text(encoding="utf-8")
    # The UI only renders persisted claim states; VERIFIED is gated on
    # claim.status === 'verified' and the unverified caveat stays visible.
    assert "claim.status === 'verified'" in general
    assert "未验证 ≠ 修复失败" in general
    assert "claim.status === 'verified'" in workspaces
    assert "state.error = error.message" in workspaces
    assert "页面初始化失败" in general
    assert "请求失败" in general
    dialog = (UI / "shared" / "settings-dialog.mjs").read_text(encoding="utf-8")
    assert "dataImportInvalid" in dialog
    # Existing safety suites still exist and are the authoritative surface tests.
    for relative in (
        "tests/app/test_p0_four_surface_audit.py",
        "tests/app/test_verified_outcome_cas_revalidation.py",
        "tests/app/test_chat_general_integration.py",
    ):
        assert (ROOT / relative).is_file(), relative
