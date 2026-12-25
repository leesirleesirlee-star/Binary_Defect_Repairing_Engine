# GUI preview=1 policy decision brief (2026-12-24, M2 read-only brief on #462 head be46f552)

**Status:** M2 decision brief for M1; it is not a decision, approval, acceptance or merge recommendation. **M1 decision on preview=1 semantics is PENDING** (request comment 8003483761). This brief changes no #462 file, no #462 head and no routing code; #462 remains OPEN at head be46f55295b7e288bf63456c71adbaf8795eebce (current main dd6bc071ea53e41655a2b101689dbd044362df0a; audit snapshot base was 4263e242), module:gui, 0 formal reviews observed, M1 exact-head review pending. Current-main refresh 2026-12-25: #414 merged at `1cc2139`, #461 at `dd6bc07`, #460 at `3e85fa1` (#354 CLOSED); #462 and #418 remain open; preview=1 decision remains PENDING M1. No #418 branch edit is made or implied. No production Verified, P0 acceptance, Release or trusted claim is made.

## 1. Why M1 must decide

#418/#462 route /ui/chat/ between the default general-S1 Chat and the legacy conversation engine. The old #418 behavior treated preview=1 as an implicit legacy selector, while docs described preview as a synthetic preview mode; the PR description said legacy is only at ?mode=legacy. Reviewers flagged this ambiguity. #462's successor now fails closed: preview=1 is not consulted by routing, and legacy engine modules are imported only inside the explicit legacy branch. The remaining product/security question is what preview=1 should mean: keep a synthetic preview only on an explicit legacy route (recommended), or remove the synthetic preview entirely; and whether preview must be stripped from the URL after an automatic 409 legacy fallback. That is an M1 decision, not an M2 code change.

## 2. Current observed behavior at #462 head be46f552

Routing is fail-closed for /ui/chat/:

- Only ?mode=legacy explicitly selects legacy.
- Automatic fallback to legacy occurs only when all hold: a job query is present; mode is neither legacy nor general; /api/session fetch is ok; /api/workspaces/jobs/<id> returns HTTP 409; body is valid JSON; detail.code === "legacy_demo_route_separate". Everything else (200 general; 409 plain/other/missing/malformed body; 302/400/401/403/404/429/5xx; timeout/network error; session not ok) stays general with no legacy import/fallback. ?mode=general stays general even for a legacy 409 marker.
- preview=1 is not consulted by routing. Observed rows: /ui/chat/?preview=1 loads general Chat without legacy import or routing fetch; preview=1&job=<general job> stays general for 200/4xx/5xx/timeout/session failure; preview=1&job=<legacy job> falls back only because of the 409 legacy marker, not because of preview; preview remains in the URL after the automatic fallback, so the legacy shell's own previewMode still selects the old chatPreview synthetic preview; ?mode=legacy&preview=1 explicitly selects legacy and the old synthetic preview remains available there.
- Legacy engine modules (chat-app.mjs, chat-task.mjs, chat-stream.mjs, route-activity.mjs, chat-live.mjs) are imported only inside the explicit legacy branch; default Chat imports only chat-general.mjs. isLegacyRequest reads only mode, never preview.

## 3. Options for M1 decision

M1's decision request (comment 8003483761) frames two options; this brief follows that framing and does not select one as decided.

### Option A — preview never expands legacy routing; synthetic preview only behind explicit legacy route (M2 recommendation)

- **Semantics:** General Chat route stays strict: preview=1 alone or with any job never selects legacy, never causes a legacy import, and never changes fail-closed handling. Synthetic preview remains reachable only at the explicit legacy compatibility route ?mode=legacy&preview=1 (where the legacy shell may still use its previewMode/chatPreview branch). If M1 wants, add a sub-rule that preview is stripped from the URL after an automatic 409 legacy fallback so that a fallback to legacy does not silently activate the legacy synthetic preview; this is a separate M1 sub-decision.
- **Impact:** Minimal routing change; current #462 code already implements the routing exclusion and explicit legacy preview except the optional strip-on-fallback rule. Docs/tests can be finalized to codify Option A; docs that still describe ?preview=1 as synthetic preview must be updated to point at ?mode=legacy&preview=1 (or explicitly note general route ignores preview). No expansion of legacy routing, no new fetch/authority.
- **Compatibility:** Default general Chat unchanged; direct /ui/chat/?preview=1 links now load general Chat (already current behavior), so old synthetic-preview bookmark links need the explicit legacy URL; explicit mode=legacy&preview=1 remains compatible; fail-closed 409 marker behavior unchanged.
- **Tests:** Keep existing 62/62 Node routing probe rows asserting preview=1 never selects legacy; keep test_legacy_routing_fail_closed.py import-closure/static checks; if strip-on-fallback is chosen, add probe/unit rows asserting URL has no preview after automatic 409 fallback (and that explicit mode=legacy&preview=1 still selects preview); update docs/tests for stale preview references; run tests/app preview/routing tests.
- **Risks:** If strip-on-fallback is not chosen, preview=1&job=<legacy> still shows legacy synthetic preview after automatic fallback (marker-authorized legacy, preview value left in URL); this ambiguity is why the sub-decision matters. No verdict/verification impact either way; preview is synthetic UI content, not a verdict.

### Option B — remove synthetic preview entirely

- **Semantics:** Remove the previewMode/chatPreview branch and chatPreview import from app/static/ui/chat/chat-app.mjs (use chatTask unconditionally and loadHistory unconditionally); remove the now-unused chatPreview export from app/static/ui/chat/chat-stream.mjs (the file has no other export); remove preview=1 from the explicit legacy route as a synthetic-preview selector. Keep preview=1 never selecting legacy; keep probe rows asserting that. Update stale ?preview=1 references in app/STATIC-SHELL.md, app/static/ui/README.md, docs/gui/s6-walkthrough.md, docs/gui/g4-walkthrough.md and docs/adr/0003-conversation-console-and-runner.md, and any walkthrough links/tests that rely on ?mode=legacy&preview=1 or ?preview=1 synthetic preview.
- **Impact:** Larger GUI/docs/test diff than Option A (removes a documented synthetic preview entry point and possibly a demo/walkthrough path; changes chat-app/chat-stream assets and multiple docs); eliminates the URL-preview ambiguity after automatic fallback and removes the previewMode code path entirely. No new authority or routing expansion either way.
- **Compatibility:** Explicit mode=legacy&job=... still selects legacy but no longer offers synthetic preview; old ?preview=1 links (and legacy preview walkthrough links) lose synthetic preview and load general Chat; tests/probe rows for mode=legacy+preview=1 and preview assets must change; test_ui_preview_assets.py and preview-related walkthrough expectations need review.
- **Tests:** Update gui_routing_probe.mjs rows (preview=1 alone/general/409 marker remain non-legacy; explicit legacy preview row changes/removes); update test_legacy_routing_fail_closed.py; update/remove preview asset tests in tests/app/test_ui_preview_assets.py as appropriate; scan docs for stale ?preview=1 references; keep 200/302/400/401/403/404/409/429/5xx/timeout/session matrix and import-closure checks green.
- **Risks:** Removes a documented demo/preview surface and may break docs/screenshots/walkthroughs; larger surface for regressions; requires M1 acceptance of removing preview capability. Does not affect repair/verification semantics.

## 4. Compatibility and test matrix (decision impact)

| Route / behavior | Current #462 head | Option A (recommended) | Option B |
|---|---|---|---|
| /ui/chat/?preview=1 | General Chat; no legacy import; no routing fetch | General Chat; no legacy import (unchanged) | General Chat; previewMode/chatPreview code removed |
| /ui/chat/?preview=1&job=<general job> | General; 200/4xx/5xx/timeout/session failures stay general | Same (unchanged) | Same |
| /ui/chat/?preview=1&job=<legacy job> (409 marker) | Legacy fallback by marker; preview remains in URL so legacy synthetic preview selected | Legacy fallback by marker; preview never causes routing. Sub-decision: strip preview from URL on fallback (recommended) or leave as current | Legacy fallback by marker; no synthetic preview exists; previewMode removed |
| /ui/chat/?mode=legacy&preview=1 | Explicit legacy; old chatPreview synthetic preview | Explicit legacy; synthetic preview remains only here | Explicit legacy; synthetic preview removed |
| /ui/chat/?mode=legacy&job=<legacy job> | Explicit legacy (no preview) | Same | Same |
| ?mode=general + legacy 409 marker | Stays general | Same | Same |
| 409 plain/other/malformed, 302/400/401/403/404/429/5xx, timeout, session not ok | Stay general, no legacy import | Same | Same |
| Legacy import closure on default route | No legacy engine modules | Same | Same (previewMode removed) |

Test evidence at #462 head be46f552 (read from PR docs/comment; not executed by this audit): Node probe node tests/app/gui_routing_probe.mjs app/static/ui/chat/chat-boot.mjs reported 62/62 checks pass in #462's report; python -m pytest tests/app/test_legacy_routing_fail_closed.py -q runs the probe and static import-closure/isLegacyRequest assertions; #462 docs list 62 checks including the full status matrix for normal and preview routes, explicit mode=legacy, mode=general, and preview=1 alone. Exact-head CI run 51403024288 is recorded as success in #462/M2 reports; CI is not M1 approval or acceptance.

## 5. Recommendation and M1 decision required

- **M2 recommendation: Option A.** preview=1 must never expand legacy routing; general Chat stays strict; synthetic preview only behind the explicit mode=legacy&preview=1 compatibility route. M2 also recommends M1 decide the strip-on-fallback sub-rule: strip preview from the URL after an automatic 409 legacy fallback so the fallback cannot silently select the legacy synthetic preview (or explicitly accept current behavior if M1 prefers minimal change).
- **M1 decision REQUIRED (PENDING):** choose Option A or Option B (and, if A, the strip-on-fallback sub-rule); confirm whether preview=1 synthetic preview is retained only on the explicit legacy route or removed; then M1 reviews the chosen exact head. This brief does not assert that decision.
- **No #462 change:** no code, docs, tests, branch or PR was modified by this audit. #418 remains untouched; #462 remains pending M1 review and decision; no #462 merge/approval is requested here.

## 6. Non-claims and references

This brief is not a review verdict, approval, acceptance, merge recommendation, P0 acceptance, Release readiness, production Verified or trusted claim; it does not claim Option A or B has been decided. Preview is synthetic UI content and does not affect verdict, verification, execution or evidence authority. #462 exact-head CI/probe results are cited from the PR report, not re-executed here. Links: [PR #462](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/462) (head be46f552; preview decision comment 8003483761; CI update 8003566505); [docs/gui/unified-workspaces.md](../../docs/gui/unified-workspaces.md) (base doc; #462 branch adds the preview section); [legacy-retirement-checklist.md](legacy-retirement-checklist.md) (#460/#462/#354 context); [cross-stage-residual-risk-register.md](cross-stage-residual-risk-register.md); [p0-8-residual-register.md](p0-8-residual-register.md) (unchanged). Source fingerprints at #462 head be46f552: app/static/ui/chat/chat-boot.mjs 80f0e594d17fcf41239a3e886e8d622634c8d679da92e498651889f36e5d3074; docs/gui/unified-workspaces.md 647502a7a157226772b93b7a236fe998cdf2f906b317ac1e68b167ff28527a05; tests/app/gui_routing_probe.mjs bd79f75d6a08be93fbca716b220e0263b1f8b62cd5f4448207570d155e1229c1; tests/app/test_legacy_routing_fail_closed.py 2d51cb52baac5a20c55026b92c22aa68f88cd4afe901d3d20a1dd7ee616b5050.
