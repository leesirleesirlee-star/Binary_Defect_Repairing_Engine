# General Chat Responsive & Accessibility (Wave 6C-7)

Date: 2026-12-21. Scope: module:gui. Base: #425 / Wave 6C-6.

## Layout contract

| Viewport | Layout | Rail | Execution |
|---|---|---|---|
| >= 1280px | 3 columns | pushed static column (240–256px), animated as a layer | right pane 320–360px |
| 768–1279px | 2 columns | modal overlay drawer + scrim | right pane 320–360px |
| <= 767px | 1 column | modal overlay drawer + scrim | docked below conversation, max 42dvh, internal scroll |

- The legacy `@media (max-width: 720px) { .desktop-nav { display: none } }` rule is
  overridden for `.general-chat .desktop-nav` in `smooth.css` (loaded after
  `chat.css`), so the rail is no longer hidden while a grid track expands.
- General Chat overrides `glass.css`'s `<=1080px` pane hiding (`display:none` unless
  `show-execution`) because General Chat always owns both panes; the execution pane
  becomes a bottom panel on phones instead of disappearing.
- The rail is positioned fixed below 1280px; opening it never changes the chat width.
- The settings dialog becomes a full-height sheet below 768px with horizontal section
  navigation and touch targets at least 44px (2.75rem).

## Focus & ARIA

- Below 1280px the open rail is `role=dialog` + `aria-modal=true`; the rest of the
  shell (`main`) is `inert`. Focus moves to the rail brand button on open, Tab is
  trapped within the rail, Escape/scrim/rail close restores focus to the opener
  (header logo), and `main.inert` is cleared before focus returns.
- On desktop the rail remains a non-modal push panel; Escape and outside click still
  close it and the existing focus-return behaviour is preserved.
- Closed rail has `inert` + `aria-hidden`; its links are not reachable by Tab or AT.
- The settings dialog already restores focus to its opener; General Chat focuses the
  settings trigger and opens that dialog directly. The old intermediate flyout menu
  and its extra items are removed.
- The execution pane has an accessible label; summary toggle still exposes
  `aria-expanded`/`aria-controls`; focus-visible outlines are added for chat controls.

## Robustness

- Long values wrap (`overflow-wrap:anywhere`) in message bodies, run summary, feedback
  and chips; min-width guards prevent narrow layouts from being pushed out.
- Forced-colors and prefers-contrast fallbacks cover the rail, panes, menu, composer
  and main controls. Existing safety labels are not hidden or restyled into a verdict.

## Tests and limits

- `tests/app/test_chat_general_accessibility.py` asserts breakpoint markers, overlay
  modal/focus contract, touch targets, mobile Settings sheet and general pane
  visibility override.
- Static tests do not replace real browser checks. Real width/focus/keyboard checks
  are run in Wave 6C-9 (`tests/app/gui_browser_probe.py`) and recorded under
  `wave6c9/`; no measured width or performance result is claimed here.
