"""Wave 6C-5: General Chat uses the shared Settings system and behaviour."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHAT = ROOT / "app" / "static" / "ui" / "chat"
SHARED = ROOT / "app" / "static" / "ui" / "shared"


def test_general_chat_reuses_full_settings_dialog_and_preferences() -> None:
    source = (CHAT / "chat-general.mjs").read_text(encoding="utf-8")
    for marker in (
        "from '../shared/settings-preferences.mjs",
        "import {applySettings, getSetting, motionReduced}",
        "import {openModel, openSettings} from './chat-dialogs.mjs?v=",
        "applySettings();",
        "function preference(key, value)",
        "function openGeneralSettings(initialSection = 'general')",
        "openSettings({",
        "getModel: () => model,",
        "setModel: value => preference('model', value),",
        "clearDrafts: () => {",
        "openModel: () => openModel({t, model, preference}),",
        "initialSection,",
        "openGeneralSettings('general')",
        "settingsTrigger.addEventListener('click', () => openGeneralSettings('general'))",
        "'aria-haspopup': 'dialog'",
        "LANGUAGE_CODES.includes(storedLanguage)",
        "saveLanguage(value);",
        "window.location.reload();",
        "shouldSubmitOnEnter(event, getSetting('enterToSend'))",
        "shouldFollowUpdate({",
        "getSetting('autoScroll')",
        "function messageTime(value)",
        "el('time', {class: 'general-message-time', datetime: date.toISOString()}",
        "at: Date.now()",
    ):
        assert marker in source, marker
    for forbidden in (
        "const motionQuery",
        "const motionReduced = () =>",
        "['en', 'zh-Hans'].includes(storedLanguage)",
        "openGitHub",
        "cycleTheme",
        "innerHTML",
        "general-settings-menu",
        "settingsMenu",
    ):
        assert forbidden not in source, forbidden
    assert "data-timestamps" in (SHARED / "settings.css").read_text(encoding="utf-8")
    general = (CHAT / "general.css").read_text(encoding="utf-8")
    assert ".general-message-time" in general
    assert ".general-reply-meta" in general


def test_general_chat_settings_trigger_opens_shared_dialog_directly() -> None:
    source = (CHAT / "chat-general.mjs").read_text(encoding="utf-8")
    assert (
        "settingsTrigger.addEventListener('click', () => openGeneralSettings('general'))"
        in source
    )
    assert "'aria-haspopup': 'dialog'" in source
    for removed in (
        "general-settings-menu",
        "settingsMenu",
        "Settings…",
        "AI model",
        "GitHub cloud",
    ):
        assert removed not in source, removed


def test_settings_close_animation_and_model_dialog_stay_nested() -> None:
    dialog = (SHARED / "settings-dialog.mjs").read_text(encoding="utf-8")
    css = (SHARED / "settings.css").read_text(encoding="utf-8")
    # Settings no longer uses the generic dialog-motion close. Its own entrance
    # keyframes get a mirrored exit, then native close removes it cleanly.
    assert "enableDialogCloseMotion(modal)" not in dialog
    assert "import {enableDialogCloseMotion}" not in dialog
    assert "modal.setAttribute('data-closing', 'true');" in dialog
    assert "modal.addEventListener('animationend', finish);" in dialog
    assert "animation: settings-out 340ms cubic-bezier(.32, .72, 0, 1) both;" in css
    assert "animation: settings-backdrop-out 240ms cubic-bezier(.42, 0, .58, 1) both;" in css
    assert "@keyframes settings-out" in css
    # Configure Model must not tear down Settings: it opens on top and closing
    # it returns to the Model & API key section, not all the way back to Chat.
    assert "close();\n        setTimeout(() => adapter.openModel(), 160);" not in dialog
    assert "openConfig.focus({preventScroll: true});" in dialog
    assert "adapter.openModel();" in dialog
    assert "Keep Settings open underneath the nested model dialog." in dialog
    # A closed <dialog> must not stay display:grid for the async close-event
    # frame: that made the page ~700px taller and flashed a root scrollbar.
    assert ".settings-dialog:not([open]) { display: none; }" in css


def test_settings_back_button_is_history_not_close() -> None:
    dialog = (SHARED / "settings-dialog.mjs").read_text(encoding="utf-8")
    css = (SHARED / "settings.css").read_text(encoding="utf-8")
    copy = (SHARED / "settings-copy.mjs").read_text(encoding="utf-8")
    for marker in (
        "const history = [];",
        "let backButton;",
        "if (push && id !== active && content.children.length) history.push(active);",
        "backButton.hidden = history.length === 0;",
        "'aria-label': t('back'), title: t('back'), hidden: true",
        "activate(history.pop(), {push: false});",
    ):
        assert marker in dialog, marker
    assert "closeButton" not in dialog
    assert ".settings-close[hidden] { display: none; }" in css
    assert '"back": "返回上一步"' in copy


def test_settings_about_describes_general_s1_architecture() -> None:
    dialog = (SHARED / "settings-dialog.mjs").read_text(encoding="utf-8")
    flyout = (SHARED / "settings-flyout.mjs").read_text(encoding="utf-8")
    copy = (SHARED / "settings-copy.mjs").read_text(encoding="utf-8")
    for source in (dialog, flyout):
        assert "BinaryRepair · MVP2" not in source
        assert "G1–G4" not in source
        for key in ("aboutVersionValue", "aboutStageValue", "aboutVerification",
                    "aboutVerificationDesc", "aboutVerificationValue",
                    "aboutLegacy", "aboutLegacyDesc", "aboutLegacyValue"):
            assert key in source, key
    for marker in (
        '"aboutVersionValue": "BinaryRepair · 通用 S1"',
        '"aboutStageValue": "开放策略编写 · S1.2"',
        '"aboutVerificationValue": "双证明门"',
        (
            '"aboutVerificationDesc": "行为预言机与独立合规检查必须在同一冻结输入与哈希上'
            '同时通过；缺少任一证明都保持未验证。"'
        ),
        '"aboutLegacyValue": "G0–G4 · 历史"',
        (
            '"aboutLegacyDesc": "带签名的 G0–G4 与冻结样例仅作兼容与回归证据，'
            '不代表当前通用 S1 的能力范围。"'
        ),
    ):
        assert marker in copy, marker
    assert "version: t('aboutVersionValue')" in dialog
    assert "capabilityStage: t('aboutStageValue')" in dialog
    assert "verification: t('aboutVerificationValue')" in dialog
    assert "legacyBaseline: t('aboutLegacyValue')" in dialog


def test_settings_preferences_and_chat_helpers_behave() -> None:
    script = ROOT / "tests" / "app" / "chat_general_settings_checks.mjs"
    result = subprocess.run(
        ["node", str(script), str(ROOT)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    out = json.loads(result.stdout)
    assert out["defaults"] == {
        "motion": "system", "density": "comfortable", "fontSize": "default",
        "enterToSend": True, "autoScroll": True, "timestamps": True,
    }
    assert out["initialMotionReduced"] is False
    assert out["reduceMotion"] is True and out["datasetMotion"] == "reduce"
    assert out["datasetDensity"] == "compact"
    assert out["datasetFont"] == "large"
    assert out["datasetTimestamps"] == "off"
    assert out["enterSetting"] is False
    assert out["invalidRejected"] == [None, "compact"]
    assert out["importInvalid"] is False
    assert out["importMixed"] is True
    assert out["afterImport"] == {
        "density": "comfortable", "autoScroll": False, "bogus": None,
    }
    assert set(out["exported"]) == {
        "motion", "density", "fontSize", "enterToSend", "autoScroll", "timestamps",
    }
    assert "apiKey" not in json.dumps(out["exported"])
    assert out["afterReset"]["motion"] == "system"
    assert out["enterTrue"] == {
        "plain": True, "shift": False, "ctrl": True, "composing": False,
        "repeat": False, "notEnter": False,
    }
    assert out["enterFalse"] == {
        "plain": False, "ctrl": True, "meta": True, "shift": False,
        "ctrlShift": False,
    }
    assert out["scroll"] == {
        "near": True, "far": False, "follow": True, "off": False, "reading": False,
    }
