#!/usr/bin/env python3
# ruff: noqa: E501, B023 - embedded CDP JavaScript snippets; per-width failure closure.
"""Local Chrome DevTools probe for the General Chat GUI (Wave 6C-9).

This script is NOT collected by pytest. It starts a loopback uvicorn server and a
headless Chrome, drives the real page over CDP, and records layout, keyboard/focus,
settings, task-race and Performance-trace evidence. It requires the optional
 websocket-client package (local development only); when Chrome or that package
is unavailable the run exits with an explicit NOT_MEASURED result.
"""
from __future__ import annotations

import argparse
import base64
import gzip
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

try:
    import websocket  # type: ignore
except Exception:  # pragma: no cover - local optional dependency
    websocket = None

WIDTHS = [360, 390, 430, 768, 900, 1080, 1280, 1440, 1920]
CHROME_CANDIDATES = [
    os.environ.get("CHROME_BIN", ""),
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
]

STATE_JS = """(() => {
  const q = (sel) => { const el = document.querySelector(sel); if (!el) return null; const r = el.getBoundingClientRect(); const cs = getComputedStyle(el); return {x:r.x, y:r.y, w:r.width, h:r.height, display:cs.display, visibility:cs.visibility, position:cs.position, opacity:cs.opacity}; };
  const rail = document.querySelector('#general-rail');
  const main = document.querySelector('main#conversation');
  return {vw: innerWidth, vh: innerHeight, scrollWidth: document.documentElement.scrollWidth, bodyScrollWidth: document.body.scrollWidth, activeClass: (document.activeElement || {}).className || '', activeTag: (document.activeElement || {}).tagName || '', activeInRail: Boolean(rail && rail.contains(document.activeElement)), mainInert: Boolean(main && main.inert), railRole: rail ? rail.getAttribute('role') : null, railModal: rail ? rail.getAttribute('aria-modal') : null, railHidden: rail ? rail.getAttribute('aria-hidden') : null, rail: q('#general-rail'), scrim: q('.general-rail-scrim'), workspace: q('.general-workspace'), chat: q('.chat-main'), pane: q('.execution-pane'), header: q('.chat-header'), trigger: q('.general-settings-trigger'), dialog: q('.settings-dialog'), menu: q('#general-settings-menu')};
})()"""


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_http(url: str, timeout: float = 25.0) -> None:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                if response.status < 500:
                    return
        except Exception as exc:  # noqa: BLE001 - poll until ready
            last = exc
        time.sleep(0.2)
    raise RuntimeError("endpoint not ready: " + url + " (" + repr(last) + ")")


class CDP:
    def __init__(self, ws_url: str):
        self.ws = websocket.create_connection(ws_url, timeout=40)
        self.next_id = 0
        self.trace_events: list[dict] = []
        self.trace_done = False

    def _event(self, message: dict) -> None:
        method = message.get("method")
        params = message.get("params") or {}
        if method == "Tracing.dataCollected":
            self.trace_events.extend(params.get("value") or [])
        elif method == "Tracing.tracingComplete":
            self.trace_done = True

    def send(self, method: str, params: dict | None = None, timeout: float = 40.0) -> dict:
        self.next_id += 1
        request_id = self.next_id
        self.ws.send(json.dumps({"id": request_id, "method": method, "params": params or {}}))
        deadline = time.time() + timeout
        while time.time() < deadline:
            message = json.loads(self.ws.recv())
            if message.get("id") == request_id:
                if "error" in message:
                    raise RuntimeError(method + ": " + json.dumps(message["error"]))
                return message.get("result") or {}
            if "method" in message:
                self._event(message)
        raise TimeoutError(method)

    def wait_trace(self, timeout: float = 30.0) -> None:
        deadline = time.time() + timeout
        while not self.trace_done and time.time() < deadline:
            try:
                message = json.loads(self.ws.recv())
            except Exception:  # noqa: BLE001 - timeout/interrupt ends wait
                break
            if "method" in message:
                self._event(message)

    def evaluate(self, expression: str, await_promise: bool = False):
        result = self.send("Runtime.evaluate", {
            "expression": expression,
            "returnByValue": True,
            "awaitPromise": await_promise,
            "userGesture": True,
        })
        if "exceptionDetails" in result:
            raise RuntimeError("JS exception: " + json.dumps(result["exceptionDetails"])[:1400])
        return (result.get("result") or {}).get("value")

    def viewport(self, width: int, height: int = 900) -> None:
        self.send("Emulation.setDeviceMetricsOverride", {
            "width": width, "height": height, "deviceScaleFactor": 1, "mobile": False,
        })

    def navigate(self, url: str, settle: float = 0.5) -> None:
        self.send("Page.navigate", {"url": url})
        deadline = time.time() + 12
        while time.time() < deadline:
            try:
                ready = self.evaluate(
                    "document.readyState === 'complete' && !!document.querySelector('.general-chat')"
                )
                if ready:
                    break
            except Exception:  # noqa: BLE001 - navigation in progress
                pass
            time.sleep(0.15)
        time.sleep(settle)

    def snapshot(self) -> dict:
        raw = self.evaluate("JSON.stringify(" + STATE_JS + ")")
        return json.loads(raw)

    def click(self, selector: str, wait: float = 0.35, focus: bool = True) -> None:
        self.evaluate(
            "(() => { const el = document.querySelector(" + json.dumps(selector) + "); "
            "if (!el) throw new Error('missing selector'); "
            + ("el.focus(); " if focus else "") + "el.click(); return true; })()"
        )
        time.sleep(wait)


def start_server(repo: Path, port: int, log_path: Path) -> tuple[subprocess.Popen, Path]:
    # The app resolves var/ from its own module path, not the process cwd. Run a
    # throwaway copy (without .git/var/tests) so browser evidence never reads
    # local test tasks and never writes into the real worktree.
    env = os.environ.copy()
    root = Path(tempfile.mkdtemp(prefix="gui-probe-repo-"))
    runtime = root / "repo"
    shutil.copytree(
        repo,
        runtime,
        ignore=shutil.ignore_patterns(
            ".git", "var", "tests", "docs", "__pycache__", ".pytest_cache", ".ruff_cache", "*.log",
        ),
    )
    env["PYTHONPATH"] = str(runtime) + os.pathsep + env.get("PYTHONPATH", "")
    cmd = [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port)]
    log = open(log_path, "w", encoding="utf-8")
    proc = subprocess.Popen(cmd, cwd=str(runtime), stdout=log, stderr=subprocess.STDOUT, env=env)
    return proc, root


def find_chrome() -> str | None:
    for candidate in CHROME_CANDIDATES:
        if candidate and Path(candidate).exists():
            return candidate
    return None


def start_chrome(chrome: str, port: int, profile: Path, log_path: Path) -> subprocess.Popen:
    args = [
        chrome, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
        "--hide-scrollbars", "--remote-debugging-port=" + str(port),
        "--user-data-dir=" + str(profile), "about:blank",
    ]
    log = open(log_path, "w", encoding="utf-8")
    return subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT)


def connect_page(cdp_port: int) -> tuple[CDP, str]:
    wait_http("http://127.0.0.1:" + str(cdp_port) + "/json/version")
    with urllib.request.urlopen("http://127.0.0.1:" + str(cdp_port) + "/json", timeout=5) as response:
        targets = json.load(response)
    page = next(t for t in targets if t.get("type") == "page")
    cdp = CDP(page["webSocketDebuggerUrl"])
    cdp.send("Page.enable")
    cdp.send("Runtime.enable")
    return cdp, page.get("url", "")


def run_viewport_checks(cdp: CDP, base_url: str, outdir: Path, widths: list[int]) -> list[dict]:
    results = []
    for width in widths:
        cdp.viewport(width)
        cdp.navigate(base_url)
        before = cdp.snapshot()
        cdp.click(".general-header-logo", wait=0.55)
        opened = cdp.snapshot()
        cdp.evaluate(
            "document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape', bubbles: true, cancelable: true}))"
        )
        time.sleep(0.55)
        closed = cdp.snapshot()
        screenshot = None
        if width in (360, 1440):
            shot = cdp.send("Page.captureScreenshot", {"format": "png"})
            path = outdir / ("chat_" + str(width) + ".png")
            path.write_bytes(base64.b64decode(shot["data"]))
            screenshot = path.name
        overlay = width <= 1279
        failures: list[dict] = []

        def check(name: str, ok: bool, detail=None) -> None:
            if not ok:
                failures.append({"check": name, "detail": detail})

        check(
            "no_horizontal_overflow",
            before["scrollWidth"] <= width + 1 and opened["scrollWidth"] <= width + 1,
            {"before": before["scrollWidth"], "open": opened["scrollWidth"], "width": width},
        )
        check(
            "rail_visible_on_open",
            bool(opened.get("rail") and opened["rail"]["w"] > 100 and opened["rail"]["h"] > 100
                 and opened["rail"]["visibility"] == "visible"),
            opened.get("rail"),
        )
        if overlay:
            check("rail_is_overlay", opened["rail"]["position"] == "fixed", opened.get("rail"))
            check(
                "chat_width_unchanged",
                abs(opened["workspace"]["w"] - before["workspace"]["w"]) < 2.5,
                {"before": before["workspace"]["w"], "open": opened["workspace"]["w"]},
            )
            check("scrim_visible", float(opened["scrim"]["opacity"]) > 0.5, opened.get("scrim"))
            check("main_inert_while_open", opened["mainInert"] is True, opened.get("mainInert"))
            check(
                "rail_modal_semantics",
                opened["railRole"] == "dialog" and opened["railModal"] == "true",
                {"role": opened["railRole"], "modal": opened["railModal"]},
            )
            check("focus_enters_rail", opened["activeInRail"] is True, opened["activeClass"])
        else:
            check("desktop_rail_not_overlay", opened["rail"]["position"] != "fixed", opened.get("rail"))
            check(
                "desktop_rail_not_modal",
                opened["railRole"] is None and opened["mainInert"] is False,
                {"role": opened["railRole"], "inert": opened["mainInert"]},
            )
            check(
                "desktop_rail_pushes_chat",
                opened["workspace"]["w"] < before["workspace"]["w"] - 50,
                {"before": before["workspace"]["w"], "open": opened["workspace"]["w"]},
            )
        pane = before.get("pane") or {}
        chat = before.get("chat") or {}
        check(
            "execution_pane_visible",
            bool(pane) and pane.get("w", 0) > 100 and pane.get("h", 0) > 30 and pane.get("display") != "none",
            pane,
        )
        if before.get("pane") and before.get("chat"):
            if width <= 767:
                check("execution_below_chat_on_phone", pane["y"] >= chat["y"] + chat["h"] - 6,
                      {"chat": chat, "pane": pane})
            else:
                check("execution_beside_chat", pane["x"] >= chat["x"] + chat["w"] - 6,
                      {"chat": chat, "pane": pane})
        check(
            "rail_hidden_after_escape",
            bool(closed.get("rail") and (closed["rail"]["visibility"] == "hidden" or closed["rail"]["w"] < 1)),
            closed.get("rail"),
        )
        check("focus_returns_to_header", "general-header-logo" in closed.get("activeClass", ""), closed.get("activeClass"))
        check("main_not_inert_after_close", closed["mainInert"] is False, closed.get("mainInert"))
        check("no_overflow_after_close", closed["scrollWidth"] <= width + 1, closed["scrollWidth"])
        results.append({
            "width": width, "overlay": overlay, "passed": not failures, "failures": failures,
            "screenshot": screenshot, "rail_open": opened.get("rail"), "pane": pane, "chat": chat,
        })
    return results


def run_focus_checks(cdp: CDP, base_url: str) -> dict:
    cdp.viewport(390)
    cdp.navigate(base_url)
    cdp.click(".general-header-logo", wait=0.4)
    opened = cdp.snapshot()
    trap = cdp.evaluate("""(() => {
      const rail = document.querySelector('#general-rail');
      const f = [...rail.querySelectorAll('a[href], button:not([disabled])')];
      f[f.length - 1].focus();
      document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Tab', bubbles: true, cancelable: true}));
      const forward = document.activeElement === f[0];
      f[0].focus();
      document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Tab', shiftKey: true, bubbles: true, cancelable: true}));
      const backward = document.activeElement === f[f.length - 1];
      return {forward, backward, count: f.length};
    })()""")
    cdp.evaluate(
        "document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape', bubbles: true, cancelable: true}))"
    )
    time.sleep(0.35)
    closed = cdp.snapshot()
    checks = {
        "rail_role_dialog": opened["railRole"] == "dialog",
        "rail_aria_modal": opened["railModal"] == "true",
        "main_inert": opened["mainInert"] is True,
        "focus_enters_rail": opened["activeInRail"] is True,
        "tab_forward_wraps": trap["forward"],
        "shift_tab_backward_wraps": trap["backward"],
        "focus_returns_to_header": "general-header-logo" in closed["activeClass"],
        "main_not_inert_after_close": closed["mainInert"] is False,
        "rail_hidden_after_close": closed["railHidden"] == "true",
    }
    return {"checks": checks, "passed": all(checks.values()), "trap": trap, "active_open": opened["activeClass"]}


def run_settings_checks(cdp: CDP, base_url: str) -> dict:
    cdp.viewport(390)
    cdp.navigate(base_url)
    cdp.click(".general-header-logo", wait=0.4)
    cdp.click(".general-settings-trigger", wait=0.15)
    menu_open = cdp.evaluate("""(() => ({
      hidden: document.getElementById('general-settings-menu').hidden,
      expanded: document.querySelector('.general-settings-trigger').getAttribute('aria-expanded'),
      activeText: (document.activeElement || {}).innerText || '',
      items: [...document.querySelectorAll('#general-settings-menu [role="menuitem"]')].map((el) => el.innerText)
    }))()""")
    cdp.evaluate(
        "(document.activeElement || document).dispatchEvent(new KeyboardEvent('keydown', {key: 'ArrowDown', bubbles: true, cancelable: true}))"
    )
    time.sleep(0.1)
    arrow_text = cdp.evaluate("(document.activeElement || {}).innerText || ''")
    cdp.evaluate(
        "document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape', bubbles: true, cancelable: true}))"
    )
    time.sleep(0.1)
    menu_closed = cdp.evaluate("""(() => ({
      hidden: document.getElementById('general-settings-menu').hidden,
      activeClass: (document.activeElement || {}).className || ''
    }))()""")
    cdp.click(".general-settings-trigger", wait=0.15)
    cdp.evaluate("document.querySelector('#general-settings-menu [role=\"menuitem\"]').click()")
    time.sleep(0.25)
    dialog = cdp.evaluate("""(() => {
      const d = document.querySelector('.settings-dialog');
      if (!d) return null;
      const r = d.getBoundingClientRect();
      return {open: d.open, x: r.x, y: r.y, w: r.width, h: r.height, vw: innerWidth, vh: innerHeight};
    })()""")
    cdp.evaluate("document.querySelectorAll('.settings-nav-item')[2].click()")
    time.sleep(0.15)
    chat_settings = cdp.evaluate("""(() => {
      const section = document.querySelector('#settings-chat');
      if (!section) return null;
      const choices = [...section.querySelectorAll('.settings-choice')];
      const switches = [...section.querySelectorAll('.settings-switch')];
      if (choices.length >= 2) choices[1].click();
      if (switches.length >= 2) { switches[0].click(); switches[1].click(); }
      let saved = null;
      try { saved = JSON.parse(localStorage.getItem('binaryrepair.settings.v1') || 'null'); } catch (e) { saved = null; }
      return {choices: choices.length, switches: switches.length, saved, timestamps: document.documentElement.dataset.timestamps};
    })()""")
    cdp.evaluate("document.querySelector('.settings-close').click()")
    time.sleep(0.25)
    closed = cdp.evaluate("""(() => ({
      dialogGone: !document.querySelector('.settings-dialog'),
      activeClass: (document.activeElement || {}).className || ''
    }))()""")
    enter = cdp.evaluate("""(() => {
      const ta = document.querySelector('.general-chat textarea');
      ta.focus();
      ta.value = 'ping';
      ta.dispatchEvent(new Event('input', {bubbles: true}));
      ta.dispatchEvent(new KeyboardEvent('keydown', {key: 'Enter', code: 'Enter', keyCode: 13, which: 13, bubbles: true, cancelable: true}));
      return {feedback: (document.querySelector('.composer-feedback') || {}).innerText || '', value: ta.value};
    })()""")
    time.sleep(0.15)
    enter_after = cdp.evaluate("""(() => {
      const ta = document.querySelector('.general-chat textarea');
      const feedback = (document.querySelector('.composer-feedback') || {}).innerText || '';
      ta.focus();
      ta.dispatchEvent(new KeyboardEvent('keydown', {key: 'Enter', code: 'Enter', keyCode: 13, which: 13, ctrlKey: true, bubbles: true, cancelable: true}));
      return {feedbackBefore: feedback};
    })()""")
    time.sleep(0.2)
    enter_after["feedbackAfter"] = cdp.evaluate("(document.querySelector('.composer-feedback') || {}).innerText || ''")
    checks = {
        "menu_opens_and_focuses_first": menu_open["hidden"] is False
        and menu_open["expanded"] == "true"
        and bool(menu_open.get("items")) and menu_open["activeText"] == menu_open["items"][0],
        "menu_arrow_down_moves_focus": bool(menu_open.get("items")) and len(menu_open["items"]) > 1
        and arrow_text == menu_open["items"][1],
        "menu_escape_closes_and_returns_focus": menu_closed["hidden"] is True
        and "general-settings-trigger" in menu_closed["activeClass"],
        "settings_dialog_open_full_height": bool(dialog and dialog["open"]
        and abs(dialog["w"] - dialog["vw"]) <= 1 and abs(dialog["h"] - dialog["vh"]) <= 1),
        "chat_preferences_saved": bool(chat_settings and chat_settings["saved"]
        and chat_settings["saved"].get("enterToSend") is False
        and chat_settings["saved"].get("autoScroll") is False
        and chat_settings["saved"].get("timestamps") is False
        and chat_settings["timestamps"] == "off"),
        "dialog_close_returns_focus_to_trigger": closed["dialogGone"]
        and "general-settings-trigger" in closed["activeClass"],
        "plain_enter_does_not_submit_when_disabled": "请先添加" not in enter["feedback"],
        "ctrl_enter_submits_without_task": "请先添加" in enter_after.get("feedbackAfter", ""),
    }
    return {"checks": checks, "passed": all(checks.values()), "menu_open": menu_open,
            "dialog": dialog, "chat_settings": chat_settings, "enter": {**enter, **enter_after}}


def run_motion_and_language_checks(cdp: CDP, base_url: str) -> dict:
    cdp.viewport(390)
    cdp.evaluate("localStorage.removeItem('binaryrepair.settings.v1'); true")
    cdp.navigate(base_url)
    cdp.click(".general-header-logo", wait=0.4)
    cdp.click(".general-settings-trigger", wait=0.15)
    cdp.evaluate("document.querySelector('#general-settings-menu [role=\"menuitem\"]').click()")
    time.sleep(0.2)
    cdp.evaluate("document.querySelectorAll('.settings-nav-item')[0].click()")
    time.sleep(0.1)
    motion_set = cdp.evaluate("""(() => {
      const section = document.querySelector('#settings-general');
      const choices = [...section.querySelectorAll('.settings-choice')];
      if (choices.length >= 2) choices[1].click();
      return {choices: choices.length, motion: document.documentElement.dataset.motion};
    })()""")
    cdp.evaluate("document.querySelector('.settings-close').click()")
    time.sleep(0.25)
    cdp.evaluate("document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape', bubbles: true, cancelable: true}))")
    time.sleep(0.35)
    cdp.click(".general-header-logo", wait=0.04)
    motion = cdp.evaluate("""(() => {
      const rail = document.querySelector('#general-rail');
      const scrim = document.querySelector('.general-rail-scrim');
      const root = document.documentElement;
      return {
        motion: root.dataset.motion,
        railAnimations: rail.getAnimations({subtree: false}).length,
        railTransition: getComputedStyle(rail).transitionDuration,
        scrimTransition: getComputedStyle(scrim).transitionDuration,
        railVisible: getComputedStyle(rail).visibility
      };
    })()""")
    time.sleep(0.35)
    motion_after = cdp.evaluate("""(() => {
      const rail = document.querySelector('#general-rail');
      return {animations: rail.getAnimations({subtree: false}).length, visible: getComputedStyle(rail).visibility};
    })()""")
    cdp.evaluate(
        "document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape', bubbles: true, cancelable: true}))"
    )
    time.sleep(0.25)
    cdp.evaluate("localStorage.removeItem('binaryrepair.settings.v1'); true")
    cdp.navigate(base_url)
    cdp.click(".general-header-logo", wait=0.4)
    cdp.click(".general-settings-trigger", wait=0.15)
    cdp.evaluate("document.querySelector('#general-settings-menu [role=\"menuitem\"]').click()")
    time.sleep(0.2)
    cdp.evaluate("document.querySelectorAll('.settings-nav-item')[0].click()")
    time.sleep(0.1)
    cdp.evaluate("document.querySelector('.settings-language-option[lang=\"zh-Hant\"]').click()")
    time.sleep(1.8)
    language = cdp.evaluate("""(() => {
      let saved = null;
      try { saved = localStorage.getItem('binaryrepair.chat.language'); } catch (e) { saved = null; }
      return {lang: document.documentElement.lang, saved, hasShell: !!document.querySelector('.general-chat'), title: document.title};
    })()""")
    cdp.evaluate("localStorage.removeItem('binaryrepair.chat.language'); false")
    cdp.navigate(base_url)
    checks = {
        "motion_reduce_setting_applies": motion_set.get("motion") == "reduce" and motion["motion"] == "reduce",
        "reduced_rail_has_no_waapi_animation": motion["railAnimations"] == 0
        and motion_after["animations"] == 0,
        "reduced_css_transition_is_instant": "1e-06s" in motion["railTransition"]
        or "0.000001s" in motion["railTransition"],
        "reduced_rail_still_opens": motion_after["visible"] == "visible",
        "language_zh_hant_persists_and_boots": language["lang"] == "zh-Hant"
        and language["saved"] == "zh-Hant" and language["hasShell"] is True,
    }
    return {"checks": checks, "passed": all(checks.values()), "motion_set": motion_set,
            "motion": motion, "motion_after": motion_after, "language": language}


RACE_JS = """(async () => {
  const originalFetch = window.fetch.bind(window);
  const jobs = [
    {job_id: 'JOB-A', binary_name: 'a.elf', phase: 'general', claim_status: 'unverified'},
    {job_id: 'JOB-B', binary_name: 'b.elf', phase: 'general', claim_status: 'verified'},
    {job_id: 'JOB-C', binary_name: 'c.elf', phase: 'general', claim_status: 'unverified'},
    {job_id: 'JOB-D', binary_name: 'd.elf', phase: 'general', claim_status: 'unverified'},
  ];
  const routes = {};
  window.fetch = (input, init) => {
    const url = String(input);
    if (url === '/api/workspaces/jobs') return Promise.resolve(new Response(JSON.stringify({jobs}), {status: 200, headers: {'content-type': 'application/json'}}));
    if (routes[url]) return routes[url]();
    return originalFetch(input, init);
  };
  routes['/api/workspaces/jobs/JOB-A'] = () => new Promise(resolve => setTimeout(() => resolve(new Response(JSON.stringify({
    job_workspace: {lifecycle_state: 'admitted', admission: {status: 'accepted'}},
    patch_review: {strategy: {status: 'authored'}, review: {status: 'pending_review'}},
    evidence_release: {claim: {status: 'unverified'}}
  }), {status: 200})), 450));
  routes['/api/workspaces/jobs/JOB-B'] = () => new Promise(resolve => setTimeout(() => resolve(new Response(JSON.stringify({
    job_workspace: {lifecycle_state: 'admitted', admission: {status: 'accepted'}},
    patch_review: {strategy: {status: 'none'}, review: {status: 'no_strategy'}},
    evidence_release: {claim: {status: 'verified'}}
  }), {status: 200})), 50));
  const mod = await import('/ui/workspaces/workspaces.mjs?v=20261220d');
  const pA = mod.openWorkspaceJob('JOB-A');
  await new Promise(r => setTimeout(r, 30));
  const pB = mod.openWorkspaceJob('JOB-B');
  await Promise.allSettled([pA, pB]);
  await new Promise(r => setTimeout(r, 700));
  const summaryB = document.getElementById('run-summary').innerText;
  routes['/api/workspaces/jobs/JOB-C'] = () => new Promise(resolve => setTimeout(() => resolve(new Response(JSON.stringify({detail: {code: 'stale_failure'}}), {status: 500})), 450));
  routes['/api/workspaces/jobs/JOB-D'] = () => new Promise(resolve => setTimeout(() => resolve(new Response(JSON.stringify({
    job_workspace: {lifecycle_state: 'authored', admission: {status: 'accepted'}},
    patch_review: {strategy: {status: 'authored'}, review: {status: 'pending_review'}},
    evidence_release: {claim: {status: 'unverified'}}
  }), {status: 200})), 50));
  const pC = mod.openWorkspaceJob('JOB-C');
  await new Promise(r => setTimeout(r, 30));
  const pD = mod.openWorkspaceJob('JOB-D');
  await Promise.allSettled([pC, pD]);
  await new Promise(r => setTimeout(r, 700));
  return {
    summaryB,
    summaryD: document.getElementById('run-summary').innerText,
    error: (document.querySelector('.notice.bad') || {}).innerText || '',
    feedback: (document.querySelector('.composer-feedback') || {}).innerText || ''
  };
})()"""


def run_race_checks(cdp: CDP, base_url: str) -> dict:
    cdp.viewport(1280)
    cdp.navigate(base_url)
    result = cdp.evaluate(RACE_JS, await_promise=True)
    checks = {
        "latest_response_wins": "已验证" in result["summaryB"] and "已生成" not in result["summaryB"],
        "stale_failure_does_not_override": "已生成" in result["summaryD"]
        and "error" not in result["summaryD"].lower() and result["error"] == "",
    }
    return {"checks": checks, "passed": all(checks.values()), "result": result}


def run_perf_checks(cdp: CDP, base_url: str, outdir: Path, label: str) -> dict:
    cdp.viewport(1280)
    cdp.navigate(base_url)
    setup = cdp.evaluate("""(async () => {
      const originalFetch = window.fetch.bind(window);
      const jobs = [{job_id: 'JOB-P', binary_name: 'perf.elf', phase: 'general', claim_status: 'verified'}];
      window.fetch = (input, init) => {
        const url = String(input);
        if (url === '/api/workspaces/jobs') return Promise.resolve(new Response(JSON.stringify({jobs}), {status: 200, headers: {'content-type': 'application/json'}}));
        if (url === '/api/workspaces/jobs/JOB-P') return Promise.resolve(new Response(JSON.stringify({
          job_workspace: {lifecycle_state: 'admitted', admission: {status: 'accepted'}},
          patch_review: {strategy: {status: 'authored'}, review: {status: 'pending_review'}},
          evidence_release: {claim: {status: 'unverified'}}
        }), {status: 200, headers: {'content-type': 'application/json'}}));
        return originalFetch(input, init);
      };
      window.__perf = {longtasks: [], shifts: []};
      try {
        new PerformanceObserver(list => { for (const entry of list.getEntries()) window.__perf.longtasks.push({start: entry.startTime, duration: entry.duration}); }).observe({entryTypes: ['longtask']});
      } catch (e) { window.__perf.longtaskError = String(e); }
      try {
        new PerformanceObserver(list => { for (const entry of list.getEntries()) window.__perf.shifts.push({start: entry.startTime, value: entry.value, hadRecentInput: entry.hadRecentInput}); }).observe({entryTypes: ['layout-shift']});
      } catch (e) { window.__perf.shiftError = String(e); }
      const mod = await import('/ui/workspaces/workspaces.mjs?v=20261220d');
      await mod.openWorkspaceJob('JOB-P');
      await new Promise(r => setTimeout(r, 500));
      return {toggleVisible: !document.querySelector('.general-summary-toggle').hidden};
    })()""", await_promise=True)
    cdp.send("Performance.enable")
    before_metrics = {m["name"]: m["value"] for m in cdp.send("Performance.getMetrics").get("metrics", [])}
    cdp.trace_events = []
    cdp.trace_done = False
    cdp.send("Tracing.start", {
        "categories": "devtools.timeline,blink.user_timing",
        "transferMode": "ReportEvents",
    })
    cdp.click(".general-header-logo", wait=0.6)
    cdp.click(".general-rail-brand", wait=0.6)
    cdp.click(".general-summary-toggle", wait=0.65)
    cdp.click(".general-summary-toggle", wait=0.65)
    time.sleep(0.15)
    after_metrics = {m["name"]: m["value"] for m in cdp.send("Performance.getMetrics").get("metrics", [])}
    cdp.send("Tracing.end")
    cdp.wait_trace(30)
    perf_entries = cdp.evaluate("window.__perf")
    trace_path = outdir / ("trace_" + label + ".json.gz")
    with gzip.open(trace_path, "wt", encoding="utf-8") as handle:
        json.dump(cdp.trace_events, handle)
    events = cdp.trace_events
    durations: dict[str, list[float]] = {}
    for event in events:
        if event.get("ph") == "X" and event.get("name"):
            durations.setdefault(event["name"], []).append(float(event.get("dur", 0)))
    wanted = ["Layout", "UpdateLayoutTree", "RecalcStyle", "Paint", "CompositeLayers", "RunTask"]
    trace_summary = {
        name: {"count": len(durations.get(name, [])), "duration_ms": round(sum(durations.get(name, [])) / 1000.0, 3)}
        for name in wanted
    }
    metric_names = [
        "LayoutCount", "RecalcStyleCount", "LayoutDuration", "RecalcStyleDuration",
        "ScriptDuration", "TaskDuration", "JSHeapUsedSize",
    ]
    deltas = {
        name: round(after_metrics.get(name, 0) - before_metrics.get(name, 0), 6)
        for name in metric_names
    }
    longtasks = perf_entries.get("longtasks", [])
    shifts = perf_entries.get("shifts", [])
    return {
        "setup": setup,
        "trace_file": trace_path.name,
        "trace_event_count": len(events),
        "trace": trace_summary,
        "metrics": deltas,
        "longtasks": {"count": len(longtasks), "total_ms": round(sum(x["duration"] for x in longtasks), 2)},
        "layout_shifts": {"count": len(shifts), "total": round(sum(x["value"] for x in shifts), 5)},
        "observer": {"longtaskError": perf_entries.get("longtaskError"), "shiftError": perf_entries.get("shiftError")},
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", default=".")
    parser.add_argument("--out", default="gui_browser_results")
    parser.add_argument("--label", default="final")
    parser.add_argument("--metrics-only", action="store_true")
    parser.add_argument("--widths", default=",".join(str(w) for w in WIDTHS))
    parser.add_argument("--chrome", default="")
    parser.add_argument("--cpu-throttle", type=int, default=1)
    parser.add_argument("--server-port", type=int, default=0)
    args = parser.parse_args()
    repo = Path(args.repo).resolve()
    outdir = Path(args.out).resolve()
    outdir.mkdir(parents=True, exist_ok=True)
    result: dict = {"label": args.label, "repo": str(repo), "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "checks": {}}
    try:
        result["head"] = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=False,
        ).stdout.strip()
    except Exception:  # noqa: BLE001
        result["head"] = ""
    chrome = args.chrome or find_chrome()
    if websocket is None or not chrome:
        result["status"] = "NOT_MEASURED"
        result["reason"] = "websocket-client or Chrome unavailable"
        (outdir / ("probe_" + args.label + ".json")).write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps({"status": result["status"], "reason": result["reason"], "label": args.label}, ensure_ascii=False))
        return 0
    server_port = args.server_port or free_port()
    cdp_port = free_port()
    profile = Path(tempfile.mkdtemp(prefix="gui-probe-chrome-"))
    server = None
    data_dir = None
    browser = None
    cdp = None
    try:
        server, data_dir = start_server(repo, server_port, outdir / ("server_" + args.label + ".log"))
        base_url = "http://127.0.0.1:" + str(server_port) + "/ui/chat/"
        wait_http("http://127.0.0.1:" + str(server_port) + "/healthz")
        browser = start_chrome(chrome, cdp_port, profile, outdir / ("chrome_" + args.label + ".log"))
        cdp, _ = connect_page(cdp_port)
        with urllib.request.urlopen("http://127.0.0.1:" + str(cdp_port) + "/json/version", timeout=5) as response:
            version = json.load(response)
        result["chrome"] = version.get("Browser")
        result["base_url"] = base_url
        result["status"] = "MEASURED"
        result["cpu_throttle"] = args.cpu_throttle
        if args.cpu_throttle > 1:
            cdp.send("Emulation.setCPUThrottlingRate", {"rate": args.cpu_throttle})
        if not args.metrics_only:
            widths = [int(w) for w in args.widths.split(",") if w.strip()]
            result["widths"] = widths
            result["checks"]["viewport"] = run_viewport_checks(cdp, base_url, outdir, widths)
            result["checks"]["focus"] = run_focus_checks(cdp, base_url)
            result["checks"]["settings"] = run_settings_checks(cdp, base_url)
            result["checks"]["motion_language"] = run_motion_and_language_checks(cdp, base_url)
            result["checks"]["race"] = run_race_checks(cdp, base_url)
        result["perf"] = run_perf_checks(cdp, base_url, outdir, args.label)
        if not args.metrics_only:
            failures = []
            for row in result["checks"]["viewport"]:
                if not row["passed"]:
                    failures.append({"width": row["width"], "failures": row["failures"]})
            for name in ("focus", "settings", "motion_language", "race"):
                if not result["checks"][name]["passed"]:
                    failures.append({"suite": name, "checks": result["checks"][name]["checks"]})
            result["pass"] = not failures
            result["failures"] = failures
        else:
            result["pass"] = None
        (outdir / ("probe_" + args.label + ".json")).write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps({
            "label": args.label, "status": result["status"], "pass": result.get("pass"),
            "failure_groups": len(result.get("failures", [])),
            "trace_file": result["perf"]["trace_file"],
            "trace": result["perf"]["trace"],
            "longtasks": result["perf"]["longtasks"],
        }, ensure_ascii=False))
        return 0
    except Exception as exc:  # noqa: BLE001 - record probe failure as evidence
        result["status"] = "ERROR"
        result["error"] = type(exc).__name__ + ": " + str(exc)
        (outdir / ("probe_" + args.label + ".json")).write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps({"status": "ERROR", "error": result["error"]}, ensure_ascii=False))
        return 2
    finally:
        if cdp is not None:
            try:
                cdp.ws.close()
            except Exception:  # noqa: BLE001
                pass
        for proc in (browser, server):
            if proc is not None:
                try:
                    proc.terminate()
                    proc.wait(timeout=8)
                except Exception:  # noqa: BLE001
                    try:
                        proc.kill()
                    except Exception:  # noqa: BLE001
                        pass
        shutil.rmtree(profile, ignore_errors=True)
        if data_dir is not None:
            shutil.rmtree(data_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
