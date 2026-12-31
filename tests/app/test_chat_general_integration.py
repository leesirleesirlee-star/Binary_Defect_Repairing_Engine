"""Chat is the default general-S1 entry; legacy v1-v4 is an explicit route."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app

ROOT = Path(__file__).resolve().parents[2]
UI = ROOT / "app" / "static" / "ui"


def test_chat_defaults_to_general_boot_not_legacy_engine() -> None:
    client = TestClient(app)
    page = client.get("/ui/chat/")
    assert page.status_code == 200
    assert "chat/chat-boot.mjs" in page.text
    assert "chat/general.css" in page.text
    # Both the old engine and its Route-A monitor are loaded only by the boot
    # router when the legacy route is explicitly selected.
    assert "chat/chat-app.mjs" not in page.text
    assert "chat/route-activity.mjs" not in page.text

    boot = (UI / "chat" / "chat-boot.mjs").read_text(encoding="utf-8")
    assert "mode') === 'legacy'" in boot
    assert "import('./chat-general.mjs" in boot
    assert "import('./chat-app.mjs" in boot
    assert "import('./route-activity.mjs" in boot


def test_workspaces_url_is_the_separate_full_details_page() -> None:
    client = TestClient(app)
    response = client.get("/workspaces")
    assert response.status_code == 200
    assert "修复详情" in response.text
    assert "workspaces/workspaces.mjs" in response.text
    assert "workspaces/workspaces.css" in response.text


def test_general_chat_only_uses_general_upload_and_not_legacy_probe() -> None:
    source = (UI / "chat" / "chat-general.mjs").read_text(encoding="utf-8")
    for forbidden in (
        "/api/tasks/probe",
        "/api/pipeline/live",
        "/api/g4/",
        "innerHTML",
        "verdict-word",
    ):
        assert forbidden not in source, forbidden
    for marker in (
        "/api/github/status",
        "/api/assistant/key",
        "mountWorkspace",
    ):
        assert marker in source, marker
    # The general mode keeps the old Chat pattern: conversation + composer on
    # the left, execution details on the right. It must not collapse back into
    # the retired standalone workbench-only page.
    for marker in (
        "general-hero",
        "general-transcript",
        "class: 'composer'",
        "class: 'execution-pane glass general-execution'",
        "id: 'workspace-root'",
        "showSidebar: false",
        "settingsTrigger.addEventListener('click', () => openGeneralSettings('general'))",
        "'aria-haspopup': 'dialog'",
        "icon('menu', 17)",
        "general-summary-toggle",
        "general-header-logo",
        "general-rail-scrim",
        "closeRail(true)",
        "rail-logo-pending",
        "rail-closing",
        "function animateRail(opening, token)",
        "translate3d(-0.75rem, 0, 0)",
        "const RAIL_MS = 200;",
        "const RAIL_PUSH_OPEN_MS = 460;",
        "const RAIL_PUSH_CLOSE_MS = 420;",
        "shell.animate([",
        "gridTemplateColumns: toCols",
        "const SUMMARY_MS = 440;",
        "const SUMMARY_FADE_MS = 220;",
        "railMotion = animateRail(true, token)",
        "railMotion = animateRail(false, token)",
        "opacity: 0, transform: 'translate3d(0, 6px, 0)'",
        "shell.classList.add('summary-transitioning')",
        "summaryToggleBusy = true;",
        "executionPane.animate(",
        "paddingLeft: fromScrollStyle.paddingLeft",
        "if (next) revealSummaryDetails();",
        "settleRailMotion()",
        "cancelSummaryMotion()",
        "binaryrepair:settings",
        "general-progress-card",
        "general-progress-head",
        "data-link",
    ):
        assert marker in source, marker
    assert "general-header-hint" not in source
    # Desktop rail keeps the tuned grid-track push; the details toggle now
    # shares that explicit WAAPI frame tween for its compact-to-expanded slide.
    for forbidden in (
        "void shell.offsetWidth",
        "shell.offsetWidth",
        "general-settings-menu",
        "settingsMenu",
        "openGeneralSettings('model')",
        "openGeneralSettings('github')",
    ):
        assert forbidden not in source, forbidden


def test_general_chat_composer_tray_glass_and_no_persistent_hint() -> None:
    source = (UI / "chat" / "chat-general.mjs").read_text(encoding="utf-8")
    css = (UI / "chat" / "general.css").read_text(encoding="utf-8")
    # The old persistent "right pane does not write verdicts" hint is gone for
    # an existing task; real errors/loading feedback is still owned elsewhere.
    assert "可继续向助手提问" not in source
    assert "右侧详情不会写入裁决，除非 verifier 持久化结果" not in source
    assert "right pane only renders persisted verifier results" not in source
    assert "else if (hasTask) feedback.textContent = '';" in source
    # Attachment choices moved from composer-tools into the peek/spring tray.
    old_tools = (
        "binaryInput, casesInput, contractInput,\n"
        "    attachBinary, attachCases, attachContract,"
    )
    assert old_tools not in source
    for marker in (
        "class: 'general-attach-tray'",
        "class: 'general-attach-peek'",
        "class: 'control general-attach-option'",
        "'aria-expanded': 'false', 'aria-controls': 'general-attach-options'",
        "attachOptions.inert = true;",
        "attachOptions.inert = !next;",
        "attachPeek.setAttribute('aria-expanded', String(next));",
        "attachTray.animate(next ? [",
        "scale(1.025)",
        "duration: next ? 560 : 260",
        "cancelAttachTrayMotion()",
        "el('div', {class: 'general-composer-wrap'}, attachTray, composer)",
    ):
        assert marker in source, marker
    # Chat never asks the user for a repair contract: only binary + cases are
    # attached, and the upload asks the backend to generate the boundary.
    assert "text('合同', 'Contract')" not in source
    assert "contractInput" not in source
    assert "contractFile" not in source
    assert "contract_base64" not in source
    assert "auto_contract: true" in source

    for marker in (
        "body:has(.general-chat)",
        "--chat-pane-bg: linear-gradient(",
        "--chat-aurora-a: rgba(88, 75, 232, .60);",
        "backdrop-filter: var(--chat-pane-blur) !important;",
        "backdrop-filter: blur(22px) saturate(145%) !important;",
        (
            ".general-chat:is(.rail-logo-pending, .rail-closing, .summary-transitioning) "
            ".chat-main.glass,"
        ),
        (
            "@media (prefers-reduced-transparency: reduce), (prefers-contrast: more), "
            "(forced-colors: active)"
        ),
        ".general-attach-tray {",
        "grid-template-rows: auto 0fr;",
        ".general-attach-tray[data-open=\"true\"] {",
        "grid-template-rows: auto 1fr;",
        ".general-attach-option {",
    ):
        assert marker in css, marker
    option_block = css.split(".general-attach-option {", 1)[1].split("}", 1)[0]
    assert "border: 0;" in option_block
    assert "background: transparent;" in option_block


def test_welcome_primary_entry_is_general_chat_not_separate_workspaces_page() -> None:
    html = TestClient(app).get("/welcome").text
    assert 'href="/workspaces"' not in html
    assert 'href="/ui/chat/"' in html
    assert "通用修复" in html
    assert "旧版步骤退到兼容入口" in html


def test_legacy_compatibility_route_is_explicitly_marked_in_the_old_shell() -> None:
    source = (UI / "chat" / "chat-app.mjs").read_text(encoding="utf-8")
    assert "const legacyMode = params.get('mode') === 'legacy';" in source
    assert "t(legacyMode ? 'legacyConversation' : 'conversation')" in source
    assert "href: '/ui/chat/'" in source
    assert "t('backToGeneral')" in source
