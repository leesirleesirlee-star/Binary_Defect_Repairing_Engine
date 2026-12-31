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
- **Run details**: opening `详情` restores the explicit WAAPI frame tween. The
  destination DOM is rendered first, then the real workspace `grid-template-columns`
  and execution-pane `height` are tweened for 440 ms on the same curve, while the
  scroll side padding is tweened from the compact `.28rem` to `.8rem`. Both states
  use the same header/progress-head/row heights, so the five badges stay on one Y
  and glide horizontally from the compact rail into the expanded pane. A
  `summary-transitioning` state hides reflow-prone text during the slide; at the
  landing heading, progress title, row subtitles/status pills and footer fade in
  (180 ms, footer 220 ms with a 6px rise). Closing runs the frame tween in reverse
  and returns to compact labels. `summaryToggleBusy` prevents overlapping toggles.
- **Reduced motion**: all JS decisions use the shared `motionReduced()`; the shared
  preferences module now emits `binaryrepair:settings` when the OS
  `prefers-reduced-motion` changes too. In-flight rail motion settles immediately and
  any summary slide/fade is cancelled to its already-decided final state when reduce
  motion becomes active. CSS still applies `html[data-motion="reduce"]` and
  `prefers-reduced-motion: reduce`.
- **Composer tray**: the attachment head starts tucked behind the composer; a click
  plays a WAAPI spring (560 ms open with scale/translate overshoot, 260 ms close)
  while CSS unfolds the borderless options row (0fr→1fr, 320 ms) and fades the
  `二进制`/`用例` buttons in after ~90 ms. Hidden choices are `inert`/`aria-hidden`;
  outside click and Escape close the tray. The spring is skipped under reduced
  motion. There is no user contract button; Chat uploads with `auto_contract`
  and the backend generates a provisional `RepairContractV1` boundary.
- **Frosted glass**: General Chat uses real `backdrop-filter` blur/saturation at rest
  (28 px panes, 22 px composer) over a deeper chromatic page backdrop, with an inset
  top highlight. The blur is disabled only while `.rail-logo-pending`,
  `.rail-closing` or `.summary-transitioning` marks a layout-moving frame; it returns
  at rest. `prefers-reduced-transparency`/contrast/forced-colors keep opaque fallbacks.
- Durations: desktop push 460 ms open / 420 ms close, overlay drawer 200 ms, details
  frame slide 440 ms, landed details fade 180–220 ms, attachment spring 560 ms open /
  260 ms close. Details layout motion is an explicit click-triggered WAAPI tween;
  CSS never runs a layout transition.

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
