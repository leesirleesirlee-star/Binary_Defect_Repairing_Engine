# GUI Motion & Layout Performance (Wave 6C-6)

Date: 2026-12-21. Scope: module:gui. Base: #424 / Wave 6C-5.

## What changed

- **Rail**: opening/closing no longer tweens `grid-template-columns`. The rail's
  layout column switches once per state change; the rail itself is a separate layer
  animated with `translate3d` + `opacity` (200 ms). The hand-off ghost still uses only
  `transform`/`opacity`. Rapid toggles cancel the active motion through a token and
  clean up, and the final class/`aria-expanded` state always matches the intended
  open/closed state.
- **Run details**: `toggleSummaryExpanded()` no longer reads `offsetWidth`, measures
  grid tracks or execution-pane height, or animates `gridTemplateColumns`/`height`.
  It swaps content once and fades/slides only the new footer (180 ms, transform +
  opacity). Buttons still update `aria-expanded`, and no `summary-transitioning` state
  remains.
- **Reduced motion**: all JS decisions use the shared `motionReduced()`; the shared
  preferences module now emits `binaryrepair:settings` when the OS
  `prefers-reduced-motion` changes too. In-flight rail motion settles immediately and
  the summary reveal is cancelled when reduce motion becomes active. CSS still applies
  `html[data-motion="reduce"]` and `prefers-reduced-motion: reduce`.
- Durations are bounded: buttons/typing keep existing short transitions, drawer 200 ms,
  details reveal 180 ms. No long 420–460 ms layout tween remains.

## What did not change

- No product state, Job, Verifier, Outcome, approval or verdict logic was touched.
- The rail still occupies a static column in this wave; the mobile overlay drawer and
  768/1280 breakpoints are delivered in Wave 6C-7.
- No performance numbers are claimed here. Browser Performance traces are collected in
  Wave 6C-9 and will be reported separately with environment limits.

## Tests

- `tests/app/test_chat_general_motion.py`: static forbidden-token checks on
  `chat-general.mjs` / `smooth.css` / `general.css`, duration and helper markers, plus
  a Node check that OS motion change updates the root dataset and emits the shared
  settings event.
- `tests/app/test_chat_general_integration.py` markers updated to the new
  implementation (old marker assertions removed).
- Existing settings, integration and preview-asset tests remain green; `ruff check .`
  and targeted tests passed locally.
