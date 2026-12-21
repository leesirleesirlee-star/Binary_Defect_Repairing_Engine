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
        "openGeneralSettings('model')",
        "openGeneralSettings('github')",
        "settingsMenuItems()",
        "event.key === 'ArrowDown'",
        "closeSettingsMenu(); settingsTrigger.focus(); action(event);",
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
    ):
        assert forbidden not in source, forbidden
    assert "data-timestamps" in (SHARED / "settings.css").read_text(encoding="utf-8")
    general = (CHAT / "general.css").read_text(encoding="utf-8")
    assert ".general-message-time" in general
    assert ".general-reply-meta" in general


def test_general_chat_settings_menu_keeps_legacy_entry_and_accessibility() -> None:
    source = (CHAT / "chat-general.mjs").read_text(encoding="utf-8")
    assert "id: 'general-settings-menu'" in source
    assert "role: 'menu'" in source
    assert "'aria-haspopup': 'menu'" in source
    assert "'aria-controls': 'general-settings-menu'" in source
    assert "'aria-expanded': 'false'" in source
    assert "href: '/ui/chat/?mode=legacy'" in source
    assert "Settings…'" in source
    assert "AI model'" in source
    assert "GitHub cloud'" in source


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
