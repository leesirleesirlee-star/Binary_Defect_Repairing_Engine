# GUI Motion & Layout Performance (Wave 6C-6 + rail restoration)

Date: 2026-12-21. Scope: module:gui. Base: #424 / Wave 6C-5.

## What changed

- **Rail (desktop >=1280px)**: the tuned 2026-12-20 push choreography is restored
  on top of the Wave 6C feature stack. `openRail` tweens the real shell
  `grid-template-columns` with WAAPI (460 ms, `cubic-bezier(.32,.72,0,1)`), so the
  fixed-width rail content is clipped by the growing column and reveals
  left-to-right, while the chat column shifts right and narrows. Closing mirrors it
  in 420 ms. The logo ghost travels on the same curve into the reserved, hidden rail
  logo slot and hands off atomically when the frame motion ends.
- **Rail (<=1279px overlay)**: the responsive modal drawer stays on its compositor
  path: the layout column stays static and the fixed-position rail animates
  `translate3d` + `opacity` (200 ms), with scrim, focus trap, `role=dialog` and
  `aria-modal`. Rapid overlay toggles cancel via a token; desktop push ignores a
  second toggle until its frame tween completes.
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
- Durations: desktop push 460 ms open / 420 ms close, overlay drawer 200 ms, details
  reveal 180 ms. The details toggle never animates layout properties.

## What did not change

- No product state, Job, Verifier, Outcome, approval or verdict logic was touched.
- The three breakpoints and the mobile overlay drawer from Wave 6C-7 are unchanged.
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
