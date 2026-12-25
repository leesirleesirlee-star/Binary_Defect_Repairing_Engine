# GUI Acceptance Matrix (Wave 6C-9)

Date: 2026-12-21. Scope: module:gui. Base: #427 / Wave 6C-8. Device: local Mac
(arm64, macOS 13.5), Chrome 159.0.8154.108, Node 20.20.2, Python 3.11.8.

## Categories and deterministic gates

| Category | Coverage | Deterministic tests | Browser probe |
|---|---|---|---|
| Settings | direct shared dialog entry, enter/auto-scroll/timestamps, motion/density/font, language persistence, import/export/reset without secrets | `test_chat_general_settings.py`, `test_chat_general_motion.py` | direct trigger open with no flyout, full-height mobile sheet, chat toggles saved, Enter vs Ctrl+Enter, motion reduce, zh-Hant reload |
| Responsive | 1280/768/767 breakpoints, overlay drawer, mobile execution bottom panel, mobile settings sheet | `test_chat_general_accessibility.py` | widths 360/390/430/768/900/1080/1280/1440/1920, no overflow, rail overlay/push, pane placement |
| Accessibility | aria-expanded/controls, role=dialog/aria-modal, main+content inert, focus trap, focus return, inert hidden rail, focus-visible, forced-colors/prefers-contrast, touch targets | `test_chat_general_accessibility.py` | focus enters rail, Tab/Shift+Tab wrap, Esc close + focus return, dialog focus restore |
| Motion | desktop rail push WAAPI 460/420ms, <=1279px overlay translate/opacity 200ms, details node slide WAAPI 440ms with landed detail fade 180–220ms, attachment tray spring 560/260ms, reduce-motion JS + CSS | `test_chat_general_motion.py`, `test_chat_general_settings.py` | push geometry mid-frame + final, overlay animations, details nodes stay on one Y while sliding left, tray overshoot mid-frame + inert closed options, reduce setting yields 0 rail WAAPI animations and 1e-06s CSS transitions while opening |
| State | latest-only view gate + AbortController, stale success/failure ignored, full headless signature, assistant stale guard | `test_gui_state_rendering.py` | delayed JOB-A vs JOB-B, delayed failing JOB-C vs JOB-D; latest wins, no error overwrite |
| Rendering | stable message ids, keyed node reuse, typing row, scroll preservation, long text wrap | `test_gui_state_rendering.py`, `test_chat_general_settings.py` | long conversation / repeated poll stress is covered by Node/DOM checks; real long-session stress remains a recommended follow-up |
| Safety UI | claim states only render persisted values; VERIFIED gated on verified, UNVERIFIED caveat, no verdict derivation | existing `test_p0_four_surface_audit.py`, `test_verified_outcome_cas_revalidation.py`, `test_p0_8_residual_four_surface.py` (on #423 stack) | visual labels remain in DOM; browser probe does not change claim state |
| Error UI | session/bootstrap/request feedback, import invalid handling, API error notices | existing app/API tests + static assertions in `test_gui_acceptance_matrix.py` | stale JOB-C failure produces no `.notice.bad` and does not replace JOB-D |

## Browser probe

`tests/app/gui_browser_probe.py` is an optional local tool (not named `test_*`, so CI
does not collect it). It starts a loopback uvicorn server and headless Chrome, drives
the real page over CDP, and writes `probe_<label>.json`, screenshots and gzipped
Chrome traces. If Chrome or `websocket-client` is unavailable it writes
`status: NOT_MEASURED` and does not claim success.

Commands (from the repository root, with the local virtualenv on PYTHONPATH):

`python tests/app/gui_browser_probe.py --repo . --out <evidence>/final --label final`

`python tests/app/gui_browser_probe.py --repo . --out <evidence>/final-4x --label final-4x --cpu-throttle 4`

`python tests/app/gui_browser_probe.py --repo <418-baseline-worktree> --out <evidence>/baseline-418 --label baseline-418 --metrics-only`

## Measured evidence (local, 2026-12-21)

Final stack head: 172be52b1cd05ed73291e6b750f9ae5a35babcd7. Baseline: #418 head bbf5c8af273511e88967455fe387dbbebbbd8915. The probe copies the repo to a throwaway directory (no .git/var/tests) and starts uvicorn there, so local test tasks cannot affect the run. Final full run: `pass: true`; all nine viewport widths and focus/settings/motion+language/race suites passed; zero desktop long tasks. Baseline was run in `--metrics-only` mode so its visual/layout assertions are not compared. The 4x CPU-throttled runs are synthetic desktop emulation, not a physical mobile device.

| Metric (rail open+close + details toggle x2, 1280px) | #418 baseline | Final stack | Final @ 4x CPU throttle (synthetic) |
|---|---|---|---|
| Trace Layout count / duration | 120 / 33.591 ms | 11 / 23.277 ms | 12 / 28.537 ms (baseline 120 / 95.632 ms) |
| Trace Paint count / duration | 471 / 29.510 ms | 89 / 14.979 ms | 89 / 21.070 ms (baseline 471 / 111.679 ms) |
| Trace UpdateLayoutTree count / duration | 149 / 19.776 ms | 87 / 37.304 ms | 87 / 32.885 ms (baseline 148 / 46.937 ms) |
| Performance LayoutCount / LayoutDuration | 119 / 0.034166 s | 11 / 0.023454 s | 11 / 0.028870 s (baseline 119 / 0.098138 s) |
| Performance RecalcStyleCount / Duration | 149 / 0.019430 s | 87 / 0.036396 s | 87 / 0.032485 s (baseline 148 / 0.045422 s) |
| Performance TaskDuration | 0.121875 s | 0.144045 s | 0.157378 s (baseline 0.365216 s) |
| Long tasks (>50ms) | 0 | 0 | 1 / 63 ms total (baseline 0 in this run) |
| Layout-shift entries | 55 (sum 0.46530) | 5 (sum 0.58009) | 5 (sum 0.58009) (baseline 56 / 0.46729) |

Interpretation: layout and paint counts/durations dropped sharply because the rail/details no longer tween layout properties. Style recalc counts also fell, but desktop `UpdateLayoutTree` duration (37.3 ms vs 19.8 ms) and TaskDuration (0.144 s vs 0.122 s) were higher in this single run, while under 4x CPU throttling TaskDuration fell (0.157 s vs 0.365 s) and Layout/Paint work fell. The final 4x run showed one 63 ms long task (baseline showed none in that run); desktop showed none. Layout-shift entry count fell from 55 to 5 while the sum rose from 0.465 to 0.580. These are single-run local measurements, not a statistical benchmark; no FPS number is claimed. The desktop recalc/task-duration regression and the 63 ms throttled long task are reported as residual observations for follow-up, not hidden.

## Limitations and honest gaps

- The 4x-throttled run is a synthetic CPU-throttled Chrome run on the same host, **not** a physical weak/mobile device; no physical device performance claim is made.
- The probe uses programmatic `.click()`/`focus()` and synthetic KeyboardEvents for determinism; real pointer/touch and screen-reader passes remain recommended manual checks.
- Long-session scrolling with hundreds of messages and the settings import file-picker dialog are covered by deterministic Node/static tests and targeted browser checks, not by a full real-browser long-session stress trace.
- Cross-tab settings synchronization is unit-tested in shared preferences, not in the single-browser probe.
- CI does not run Chrome; CI gates are the pytest/ruff checks. Browser evidence is local and saved separately. `NOT_MEASURED` is used when Chrome/websocket-client is missing.
- This matrix does not change P0-8, GUI-02/GUI-07, Gate, Stage 0 or Release status; GUI product path enforcement also requires the Jobs PR #422 and GUI PR #423 to merge on main.
