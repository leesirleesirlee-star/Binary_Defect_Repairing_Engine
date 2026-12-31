# General Chat Settings Parity (Wave 6C-5)

Date: 2026-12-21. Scope: module:gui. Base: #418 new General Chat entry.

## Why

The new General Chat entry previously exposed only four menu actions and kept its own
`motionReduced()` / Enter / language handling. That bypassed the shared settings
store used by the rest of the GUI. This change routes the default entry through the
existing Settings dialog instead of creating a second preference system.

## Implementation

- `app/static/ui/chat/chat-general.mjs` imports `openSettings` from `chat-dialogs.mjs`,
  `applySettings` / `getSetting` / `motionReduced` from `shared/settings-preferences.mjs`,
  and shared language helpers. The rail's bottom-left settings button now opens the
  complete shared Settings dialog directly; the redundant intermediate flyout menu
  (**Settings…**, **AI model**, **GitHub cloud**, legacy link) was removed. Shared
  dialog Escape/focus return remains in force and focus returns to the trigger.
  The top-right arrow is a **history Back button**, not a close button. Settings
  keeps a per-dialog visited-section stack (`history` + `active`); it is hidden on
  the first section, appears after the first section change, and pops back one
  section at a time (hiding again when the stack is empty). Closing uses
  `Escape`/`完成`: both play the entrance keyframes in reverse, `settings-out`
  (340 ms; opacity 1→0, translateY 0→10px, scale 1→.985) and
  `settings-backdrop-out` (240 ms), then native close removes the dialog. Closed
  `<dialog>` elements are explicitly taken out of layout with
  `:not([open]) { display:none }`. Without that rule the site's `display:grid`
  briefly put the just-closed dialog back in normal flow before the async close
  event removed it, making the document ~700px taller and flashing a 15px root
  scrollbar that squeezed the Chat UI for a frame.
  **Configure model** opens as a nested modal on top of Settings; closing it returns
  focus to the configure button in the Model & API key section instead of dropping
  back to Chat.
- The shared dialog is adapted with theme, language, model, data, draft clearing,
  model-config and initial-section callbacks. No API key or secret is added to the
  exported settings payload; export uses `getSettings()` plus theme/language/model only.
- Language accepts every code in `shared/languages.mjs` (en, zh-Hans, zh-Hant, fr, de,
  es, pt, ja, ko), persists through `saveLanguage()` to welcome/chat/ui keys and reloads
  the page so static labels, placeholders and aria labels are rebuilt. The current
  `job` query parameter is preserved across the reload.
- Motion is read from the shared preference on every call (`system` or `reduce`), and
  `applySettings()` writes `data-motion`, `data-density`, `data-font-size` and
  `data-timestamps` on the root at boot, so the existing settings CSS applies to the
  General Chat shell, transcript and composer.
- Enter behaviour is decided by `chat/composer-keys.mjs`: with `enterToSend=true`,
  Enter submits and Shift+Enter inserts a newline; with `enterToSend=false`,
  Ctrl/⌘+Enter submits and Enter inserts a newline. IME composition and key repeat are
  ignored.
- Auto-scroll is decided by `chat/scroll-follow.mjs`: after rendering, the transcript
  follows only when `autoScroll` is on and the reader was within 48 px of the bottom
  before the update. Reading history keeps the previous scroll position.
- Messages and progress replies carry a real `at` timestamp and render a `<time>`
  element; the shared `html[data-timestamps="off"] .transcript time` rule hides it
  when the setting is off. No synthetic timestamps are added for old rows.
- Draft clearing clears the local composer and removes the one-shot welcome draft
  only; it never deletes jobs, evidence or history.

## About architecture

The shared Settings About pane and the legacy flyout preview now describe the
active General S1 architecture instead of the retired MVP2/G1–G4 labels:
version `BinaryRepair · General S1`, capability stage
`Open Strategy Authoring · S1.2`, verification path **Two-proof gate**
(behaviour oracle and independent compliance on the same frozen inputs and hashes),
and a **Legacy baseline** row marking signed G0–G4 and frozen fixtures as
compatibility/regression evidence only. Copy diagnostics includes the version,
capability stage, verification value/policy and legacy baseline. This is a
description of the approved architecture and current stage, not a general-repair
acceptance claim; S2/S3 remain separate research tracks.

## Verification

`tests/app/test_chat_general_settings.py` covers the source integration markers and
runs Node checks against the real shared preferences module and both pure helpers:
defaults, validation, set/import/reset, root data attributes, motion reduce, Enter
mapping and auto-scroll thresholds. Existing `test_chat_general_integration.py` and
`test_ui_preview_assets.py` remain green.

## Boundaries carried forward

- This is a preferences/behaviour integration only. It does not change job, verifier,
  outcome, approval or release semantics, and does not derive any verdict.
- No browser performance trace is claimed here; real Chrome measurement and the
  responsive/accessibility matrix are delivered in Waves 6C-7 and 6C-9.
- Shared settings remain browser-local and cosmetic/client behaviour only; nothing is
  sent to the backend by this change.
