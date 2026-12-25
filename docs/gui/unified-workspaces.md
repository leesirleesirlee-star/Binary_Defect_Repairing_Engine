# Unified four-workspace GUI (issue #283)

> **2026-12-20 UI integration:** Chat (`/ui/chat/`) is the single main entry.
> Its default general-S1 mode keeps the old conversation layout (collapsible
> rail, transcript + composer) and a compact, non-technical execution summary
> on the right. The full four-stage technical record and the approval/Start
> controls live on the dedicated `/workspaces?job=<id>` details page, opened
> from Chat. The page reuses the same persisted workspace projection and polls
> while execution is active. The former G4/v1–v4 conversation engine is loaded
> only from the explicit `/ui/chat/?mode=legacy` compatibility route.

> **2026-12-21 Wave 6C-6/6C-7 update:** the motion and rail notes above are
> historical for the 2026-12-20 implementation. The current implementation:
> (1) restores the tuned desktop rail push: >=1280px animates the real
> `grid-template-columns` track with WAAPI (460 ms open / 420 ms close), revealing
> fixed-width rail content left-to-right while the chat column shifts right and the
> logo ghost lands in the reserved empty slot; below 1280px the rail remains an
> overlay using `translate3d`/`opacity` (200 ms). The details toggle now uses the
> explicit WAAPI node-slide tween documented below;
> (2) uses three breakpoints: >=1280px rail + conversation + execution,
> 768–1279px overlay rail drawer + conversation + execution, <=767px overlay
> rail drawer + conversation with the execution pane docked below (max 42dvh);
> (3) makes the <=1279px rail a modal drawer with a scrim, focus trap, Escape/
> scrim close, focus return, `main.inert` while open, and `aria-hidden`/`inert`
> while closed; (4) gives the shared Settings dialog a full-height mobile sheet
> with 44px touch targets and horizontal section navigation; (5) honors both
> `prefers-reduced-motion` and the shared motion setting. See
> `docs/gui/gui-motion.md` and `docs/gui/gui-responsive-accessibility.md`.

> **Interaction-performance pass (2026-12-20):** default Chat now loads only
> its core styles; guided/events/route-activity/pet styles are injected by the
> explicit legacy boot. `chat/smooth.css` replaces live backdrop blur with
> static layered surfaces, removes paint-heavy looping animations, contains
> the large panes and marks off-screen transcript rows with
> `content-visibility:auto`. Legacy's four-node repair progress is a compact
> vertical timeline; its collapsed details column uses
> `clamp(11.5rem, 15.5vw, 14rem)` while the conversation column takes the
> remaining width. The general workspace uses a similarly slim right column.

> **Chat focus pass (2026-12-20 later):** the standalone `/workspaces?job=<id>`
> details page is now read-only detail content at full width; its redundant
> job/upload sidebar is gone. A task is owned by its conversation, so Chat no
> longer renders a second task picker in the execution pane. Chat's right pane
> defaults to the compact milestone card and opens the inline facts / full
> details link from its own "详情" toggle. The general rail is closed by default
> and lives in a real grid track behind the header logo; see the rail push
> choreography note below for the final motion. The rail toggles `inert` so its
> links are unreachable while hidden. Settings live behind the bottom-left
> three-line menu. The redundant "上传 → 准入 → 发现 → … → 证据" header hint
> was removed.

> **Collapsed details width (2026-12-20):** the general Chat details pane now
> collapses to `clamp(6.25rem, 6.6vw, 7.25rem)` (about 104 px in the 1610 px
> review window) as a 331 px-tall top card, with its heading hidden and the
> five milestones in compact two-line rows. Opening "详情" restores the 360 px
> columns with facts and the link to the full details page.

> **Details motion (2026-12-21, restored node slide):** the details toggle does
> not use View Transitions, page snapshots or shared-element names. It renders
> the destination DOM, then animates the real workspace
> `grid-template-columns`, the execution pane height and the scroll side
> padding with WAAPI (440 ms, `cubic-bezier(.32,.72,0,1)`), so no thumbnail of
> the page can be painted. Both states share the same top padding, 31.36 px
> progress-head slot and 44.24 px row pitch, so the five badges stay on one Y
> (measured 118.8→119 px, last badge 295.7→295.9 px) and travel left from the
> compact rail into the expanded pane. During `summary-transitioning`, row
> subtitles/status pills, progress title and footer are held out while header
> wrapping and label reflow are suppressed; at the landing the heading,
> progress title, subtitles/pills and footer fade in (180–220 ms). Collapsing
> runs the same frame tween in reverse with compact labels restored.
> Connector lines are separate `.pipeline-link` elements drawn only in the gap
> between two node edges (1.5 px wide, 2 px clearance), so they never overlap
> a badge. Reduced-motion users get the instant state change.

> **Milestone progress section (2026-12-20):** the five general milestones are
> integrated directly into the execution pane (no second border or card
> background) with a "修复进度" heading, completion count, gradient number
> badges, per-stage descriptions, currentColor status pills and a
> progress-coloured spine. The same borderless section compresses into the
> 104 px collapsed card (heading hidden, names and states stacked next to the
> same 28 px badges), so both states share one visual language.

> **Rail push + logo choreography (2026-12-20 final):** the rail is a real grid
> column, not an overlay. Its closed track is `0px`; clicking the header logo
> animates `grid-template-columns` to `clamp(14rem, 16.2vw, 16rem) minmax(0,1fr)`
> via WAAPI (`460ms`, `cubic-bezier(.32,.72,0,1)`). The fixed-width rail content
> is clipped by the growing track, so it reveals left-to-right without any
> reflow; the workspace in column 2 shifts right and narrows at the same time.
> The logo is handed off through a fixed-position WAAPI ghost (no snapshots):
> the header logo is hidden immediately (visibility, not a 240ms opacity fade),
> the rail logo slot keeps its layout but is hidden (`rail-logo-pending`) while
> the rail grows, and at the shared end time the ghost is removed and the real
> rail logo appears in the same frame. Closing reverses the same choreography
> (`420ms`) with `rail-closing` keeping the header slot empty until the ghost
> lands. Both motions are gated by `railToken`; content is `inert` and
> `aria-hidden` until the open motion finishes. The rail-open frames and a
> 90ms DOM probe confirmed only the ghost is visible in flight and the rail
> logo slot is truly empty until handoff.

> **Composer polish (2026-12-21):** the persistent "可继续向助手提问；右侧详情
> 不会写入裁决，除非 verifier 持久化结果。" hint is removed for an existing task;
> loading/error/composer validation feedback still uses `composer-feedback`.
> General Chat gets its own deeper aurora backdrop and real frosted panes
> (`body:has(.general-chat)` + `body[data-theme]` tokens; dark and light palettes):
> `chat-main`/`execution-pane` use translucent gradients, 28px/26px
> `backdrop-filter` blur with saturation and an inset top highlight, and the
> composer uses 22px blur with its own lighter glass tint and focus border.
> Backdrop blur is switched off only while `.rail-logo-pending`,
> `.rail-closing` or `.summary-transitioning` is active, so the rail push and
> details slide keep their cheap layout layers; `prefers-reduced-transparency`,
> `prefers-contrast: more` and forced-colors fall back to opaque surfaces.
>
> **Attachment tray (2026-12-21):** the borderless binary/case choices live in a
> frosted card behind the composer, not in `composer-tools`. Collapsed at rest it
> only peeks its rounded head (`添加材料` + chevron); clicking the head plays a
> WAAPI spring (translate + scale overshoot, 560 ms) while CSS unfolds the
> options row (0fr→1fr, 320 ms) and then fades in `二进制` and `用例`.
> Clicking outside or Escape closes it back to the compact head (260 ms);
> `aria-expanded`, `aria-controls`, `aria-hidden` and `inert` keep the hidden
> choices out of the tab order, and reduced-motion skips the spring. The tray now
> exposes only `二进制` and `用例`; there is no user-side contract upload or
> contract field in the Chat payload. Chat sends `auto_contract: true` with the
> upload, and the backend `build-general` path synthesizes a provisional
> `RepairContractV1` from ELF header/PT_LOAD facts, the uploaded case
> expectations and the optional defect note, stores it content-addressed and
> binds it to the binary/case-set hashes. Its `criteria_source` is explicitly
> `documented_process` and says it is a system-generated draft that still needs
> normal human approval; the explicit-contract API remains available for
> authoring/CI callers and is never overridden by `auto_contract`. Invalid or
> unsupported ELFs and uploads without valid cases still fail closed without a
> fabricated usable contract.
>
> **Strict `auto_contract` validation (2026-12-25, M2 GUI successor):** the GUI
> upload API accepts only a JSON boolean for `auto_contract` (`true`/`false`;
> omitted defaults to `false`). Strings, numbers, null, arrays and objects fail
> closed with HTTP 422 `invalid_request` before any upload side effect. This
> replaces #438's `auto_contract=bool(payload.get(...))` truthiness coercion in
> the GUI route; the separate main CLI coercion in `pipeline/jobs/__main__.py`
> belongs to the module:jobs successor and is not changed by this GUI-only PR.

Owner: M2 (`module:gui`). Gate: G4. Status: implementation for review
(2026-12-16); this document does not claim general repair capability or a
verified outcome.

The unified product surface is served at **`/workspaces`**
(`app/static/ui/workspaces/`) and is backed by `app/workspaces.py` and the
`/api/workspaces/**` routes in `app/api.py`. It is a thin UI over the public
Jobs Service / runner / Strategy Authoring CLI boundaries and persisted result
records; it does not import repair, verify or authoring internals and never
derives or overwrites a verdict.

Existing surfaces remain separate and working:

* Conversation / guided G4 intake (`/ui/chat/`) and Archive (`/ui/`);
* legacy fixture/demo uploads (`intake_mode = legacy_fixture_demo`) stay on
  the G4 route and are rejected by the workspace API with
  `409 legacy_demo_route_separate`; they never appear in the general job list;
* general-upload tasks are still created through the existing public
  `POST /api/tasks/upload` / RepairJobV1 admission path.

## Workspaces

1. **Job Workspace** — upload an unregistered ELF + structured case files +
   optional frozen `RepairContractV1`, create the RepairJobV1, show
   lifecycle/requirements/refusal reasons, the frozen contract document and
   case set, case records, evidence inputs, execution progress (runner plan
   steps) and the H11 journal timeline. `ContractBindingV1` is displayed as
   `admitted_static` / `static_only=true` / `executable=false` and is refused
   for authoring, approval and execution (`409 static_only_contract_binding`).
   Unsupported/invalid ELFs are explicit refusals with no strategy, candidate or
   proof.
2. **Binary & Finding** — binary profile and bounded static ELF facts from the
   admitted RepairJobV1, finding state (`not_run`/`unsupported`/
   `needs_requirements` or persisted OutcomeV2 finding), support/refusal
   reasons, frozen contract site binding, Oracle profile/scope display and
   capability version. General-upload deep analysis findings are not persisted
   in this build, so the finding is shown honestly as `not_run` with
   `analysis_finding_not_persisted` rather than invented.
3. **Patch Review** — frozen `StrategyArtifactV1` document, its exact
   descriptor `{artifact_ref, size, sha256, schema}`, CAS integrity, authoring
   request/result and provenance, frozen contract allowed-edit/resource bounds,
   human review state, approval record and binding digest, Start/Cancel
   controls, execution status/timeout/cancel, and persisted candidate /
   edit-manifest / diff ranges (from the persisted manifest `edits`; the GUI
   does not execute or diff-run an ELF).
4. **Evidence & Release** — persisted claim and `artifact_kind`,
   `verification_label` + `verified_scope` (label is only rendered together
   with scope, not_checked, excluded_criteria and limitations), failure
   attribution (`VERIFIED`/`REJECTED`/`UNVERIFIED`/`UNSUPPORTED`/`NOT_RUN`/
   `UNCERTAIN`/`BUDGET_EXHAUSTED`/`NEEDS_REQUIREMENTS`, plus
   `ORACLE_INVALID`), Oracle Profile/validation/scope, per-proof status and
   persisted records, guest attestation level/trust-root description,
   human approval, candidate/manifest/evidence bindings, and the separate
   `RepairVerificationEvidenceBundleV1` and `RepairReleaseEnvelopeV1` concepts
   with rollback/deployment records when persisted.

## API surface (session + CSRF as for the existing console)

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/workspaces/jobs` | list general_upload jobs only (legacy separate) |
| GET | `/api/workspaces/jobs/{task_id}` | four-workspace projection from persisted task/artifacts |
| PUT | `/api/workspaces/jobs/{task_id}/authoring-request` | validate and persist a frozen `StrategyAuthoringRequestV1` (its `job` must equal the persisted RepairJobV1; provider keys/endpoints rejected) |
| POST | `/api/workspaces/jobs/{task_id}/authoring` | call `python -m pipeline.ai.strategy_authoring author --root ... --request ... --out ...` as a subprocess; persist result; on `authored` validate descriptor/CAS/digest + artifact semantics, store the descriptor and clear any prior approval; on `needs_input`/`refused`/`failed` persist the structured result and return `authored=false` |
| POST | `/api/workspaces/jobs/{task_id}/approve` | human approval: requires `expected_review_binding_digest`, computes the canonical digest via the public authoring CLI `approval-digest`, validates CAS+artifact semantics via `validate-approval --root`, and persists `{approved, approved_at, approver, binding_digest, strategy_sha256, job_request_fingerprint, job_id, strategy_artifact, schema_version: "GeneralS1ApprovalV1"}` |
| POST | `/api/workspaces/jobs/{task_id}/start` | requires current approval and matching expected digest; requires `Idempotency-Key` (or body key); re-validates approval/CAS with the public CLI; replays the same key; refuses a second dispatch while active/terminal; spawns `python -m scripts.run_task --task ...` (the runner calls `python -m pipeline.jobs execute-s1`) |
| POST | `/api/workspaces/jobs/{task_id}/cancel` | requests cancellation of the active run (`cancelling`, `cancel_requested=true`); terminal completed/failed/cancelled results cannot be overwritten; already-cancelled is idempotent |

The only runtime dependencies are stdlib subprocess calls to the public CLIs
(`pipeline.jobs` via the existing runner, `pipeline.ai.strategy_authoring` for
digest/validation/authoring) and persisted JSON. `tests/app/test_read_only_boundary.py`
now checks AST imports plus exact public CLI tokens: `pipeline.ai` may appear
only as the exact public authoring CLI module string; `pipeline.repair`,
`pipeline.verify`, `app.backend` and network clients remain forbidden in
`app/*.py`.

## Approval binding and invalidation

* The approval digest is computed by the public authoring CLI
  (`approval-digest`) and validated by its `validate-approval --root` command.
  The GUI does not copy the hashing algorithm. A test checks parity with
  `scripts/run_task.py::_general_s1_approval_digest`.
* Approval binds Job ID + job request fingerprint + full strategy descriptor
  (schema/ref/size/sha256). The persisted `workspace_binding` snapshot covers
  job id/request fingerprint/binary/contract/case/evidence/strategy.
* Any changed strategy descriptor, tampered strategy CAS blob, changed job or
  artifact integrity failure, changed contract/case artifact, forged approval
  digest, replayed cross-job approval, or changed review binding clears the
  approval (persisted as `approved=false, revoked=true, revoked_reason=[...]`)
  and disables Start. Job/contract/case CAS tampering also fails closed with
  `409 artifact_integrity_mismatch` through the existing artifact integrity
  re-hash path while clearing approval. Re-approval requires the current
  expected digest; re-authoring a new strategy replaces the descriptor and
  clears the old approval.
* Start is disabled until approval is current. A duplicate `Idempotency-Key`
  replays the original run id without spawning a second runner; concurrent
  starts with different keys produce one success and one
  `409 execution_already_running`; terminal runs are never re-dispatched.

## Persisted evidence and verdict rendering rules

* The GUI renders persisted `S1ExecutionResultV1` / `RepairJobOutcomeV2` /
  evidence-bundle / release-envelope records; it never computes a verdict or
  writes `verified`.
* `S1ExecutionResultV1` alone does not carry `verification_label`,
  `verified_scope`, `OracleProfileV1` or the immutable verification bundle.
  Even if a persisted V1 record says `claim_status=verified`, the workspace
  renders it fail-closed as `unverified` with
  `verification_evidence_bundle_missing`/`verified_scope_missing`; an isolated
  VERIFIED label is never shown. `verified` is rendered only from a persisted
  `RepairJobOutcomeV2` claim that has matching `artifact_kind`,
  `verification_label`, `verified_scope.scope_label = "VERIFIED within declared
  scope"`, passed required proofs, valid oracle, `writer=verify`,
  `signed_by_verify=true` and a verdict-record hash.
* `rejected` is rendered only when a persisted OutcomeV2 has a failed required
  proof with a bound proof hash under a valid oracle; otherwise an inconsistent
  persisted claim is shown fail-closed as `uncertain` with
  `rejected_requires_valid_failed_proof`.
* Invalid oracle (`oracle_validation_status=invalid` or `oracle_invalid`) is
  displayed as `NEEDS_REQUIREMENTS` + `ORACLE_INVALID`, never rejected/verified.
* Legacy-mapped OutcomeV2 (`legacy_result_not_generic_proof`) is unverified and
  never becomes generic verified. Static-only `ContractBindingV1` jobs are
  `not_run` with `static_only_contract_binding`.
* `BehaviourProofV1` not_run with `guest_backend_unavailable` is shown as
  `behaviour: not_run`, attestation `not_available`/`not_declared` with the
  production GuestBackend (#281) note, and the claim stays `unverified`.
  Observed real run in tests: candidate generated, compliance `passed`,
  behaviour `not_run`, claim `unverified`; direct CLI `pipeline.jobs
  execute-s1` on the same job produces the same claim/proofs/bindings.
* `RepairVerificationEvidenceBundleV1` and `RepairReleaseEnvelopeV1` are
  displayed as separate concepts. Release/evidence assembly and signing tooling
  (#286) is not present in this base; when no record is persisted the projection
  reports `available=false`, `tooling.available=false`, issue `#286` and an
  explicit reason. If records are already persisted (tests use the contract
  examples), they are rendered verbatim and separately; release envelopes are
  never merged into the claim or the evidence bundle.
* The old pseudo-fields/backend labels are not treated as execution proof; the
  persisted `github-linux` label is only metadata from the service record, and
  the attestation section separately states what guest evidence exists. No
  backend/provider/class option is exposed on the unified path.

## Authoring inputs and current handoff limits

`pipeline.ai.strategy_authoring` requires a complete
`StrategyAuthoringRequestV1` (frozen job, `analysis_facts` + digest,
`capability`, `budgets`, `provider`). No upstream general analysis-facts /
capability producer is present in this base, so the GUI accepts and persists a
frozen request through the authoring-request endpoint or authoring body and
forwards it to the public authoring CLI. Without a persisted request, authoring
returns `409 needs_requirements` with `authoring_request_missing`; the request
is never fabricated by the GUI. Provider model calls still require the host
`DEEPSEEK_API_KEY` inside the authoring CLI; the key is never accepted in the
request, browser, or logs. Tests use a local test double only for the external
authoring transport boundary (the real M4 validation/CAS logic and real public
CLI digest/validation are exercised).

## Limitations and remaining follow-ups

* `scripts/gui_live_repair.py` is retired in the `module:infra` follow-up
  (#354/#358, PR #358): it is now a shim returning
  `legacy_gui_live_repair_retired`, and the historical driver is isolated at
  `tests/legacy/gui_live_repair_reference.py` with explicit opt-in only. The
  unified workspaces do not depend on it.
* `/api/pipeline/live` now returns `410 legacy_live_repair_retired` and the
  chat UI legacy live/evolve action is removed; replay of the verified sample
  remains the only legacy chat path. Product repair admission/execution belongs
  to the four-workspace Jobs surface over RepairJobV1.
* Capability display reads the persisted OutcomeV2/bundle
  `verified_scope.capability_profile` plus
  `bindings.capability_profile_sha256`. It shows capability id, version,
  profile SHA-256 and binding SHA-256, and fails closed when the profile is
  missing, incomplete, or inconsistent with the binding (no optional/nullable
  placeholder is filled in).
* General analysis findings and the production `GuestBackend` (#281) are not
  available in this base, so a real general job reaches the public path and
  honestly ends unverified/behaviour not_run. No synthetic pass or fake
  attestation is generated.
* OutcomeV2 mapping/assembly and `RepairVerificationEvidenceBundleV1` /
  `RepairReleaseEnvelopeV1` tooling (#286) are not present in this base; the
  GUI renders any persisted records and explicitly marks missing tooling. It
  does not call the contract semantic validators or fabricate OutcomeV2.
* Legacy G4/demo replay tasks and historical evidence remain separate; the
  legacy live-repair execution path is retired as above. This change claims no
  generality or verified capability.

## Chat routing fail-closed contract (2026-12-24, #418/#462)

`app/static/ui/chat/chat-boot.mjs` is the only router for `/ui/chat/`.
Legacy engine modules (`chat-app.mjs`, `route-activity.mjs`, legacy styles) are
imported only inside the explicit legacy branch selected by `?mode=legacy`.
The default branch imports only `chat-general.mjs`.

The automatic fallback `resolveLegacyJob()` switches to legacy only when all of
these hold: a `job` query is present; `mode` is neither `legacy` nor
`general`; the `/api/session` fetch is `ok`; the `/api/workspaces/jobs/<id>`
response is HTTP `409`; its body is valid JSON; and `detail.code ===
"legacy_demo_route_separate"`. Every other outcome fails closed to general Chat
with no legacy import or legacy fallback: 200 general, a 409 with a plain,
other, missing or malformed body, 302, 400, 401, 403, 404, 429, 5xx, timeout /
network error, and session `!ok`. `?mode=general` stays general even when the
job would return the legacy 409 marker.

### `preview=1` behavior (M1 Option A — fail-closed URL cleanup)

M1 decided **Option A with fail-closed URL cleanup** on 2026-12-24 (PR #462
comment 8024302612): `preview=1` must never select, expand, or implicitly
activate legacy routing/imports. Only explicit `?mode=legacy` is the legacy
selector; the general path ignores `preview`. Synthetic preview is allowed only
at explicitly requested `?mode=legacy&preview=1`. After a valid 409
`legacy_demo_route_separate` fallback, `chat-boot.mjs` strips `preview` from
the URL/fallback state and sets `mode=legacy`, so `preview=1` cannot persist as
an implicit legacy selector.

| URL | Current behavior |
| --- | --- |
| `/ui/chat/?preview=1` | General Chat loads; no legacy engine import; no fetch by routing. |
| `/ui/chat/?preview=1&job=<general job>` | General Chat; 200/4xx/5xx/timeout/session failures stay general; `preview=1` is ignored. |
| `/ui/chat/?preview=1&job=<legacy job>` | Legacy fallback only because the job's 409 `detail.code` is `legacy_demo_route_separate`; the marker, not `preview=1`, authorizes the switch. `applyLegacyFallbackSearch()` deletes `preview`, sets `mode=legacy` and replaces the URL, so the legacy shell loads without `preview=1` and the old `chatPreview` synthetic preview is not selected. |
| `/ui/chat/?mode=legacy&preview=1` | Explicit legacy compatibility route; no fallback fetch; old `chatPreview` synthetic preview remains available only here. |

`applyLegacyFallbackSearch()` is invoked only by the valid 409 fallback branch;
all other statuses/malformed/timeout/session-invalid cases stay general and do
not import legacy modules.

Test evidence:

- `node tests/app/gui_routing_probe.mjs app/static/ui/chat/chat-boot.mjs`:
  67/67 checks pass, including the full 200/302/400/401/403/404/409/429/5xx/
  timeout/session matrix for both the normal and `preview=1` routes, the
  explicit `mode=legacy`, `mode=general` and `preview=1` alone rows, and five
  fail-closed URL-cleanup checks (preview stripped, mode=legacy set, job
  preserved, replaceState URL exact, no preview in replaced URL).
- `python -m pytest tests/app/test_legacy_routing_fail_closed.py -q`:
  runs the Node probe and statically asserts that the default HTML/general
  Chat import closure contains none of `chat-app.mjs`, `chat-task.mjs`,
  `chat-stream.mjs`, `route-activity.mjs`, `chat-live.mjs`, that
  `isLegacyRequest` reads only `mode`, never `preview`, and that
  `applyLegacyFallbackSearch()` deletes `preview`/`sets mode=legacy` and is
  invoked only by the valid-409 fallback branch.

## Verification

Run in `/tmp/bdre-283` with `/tmp/bdre-venv/bin/python` and
`/tmp/bdre-venv/bin/ruff` (final results recorded in the issue/PR report):

- `ruff check .`
- `python -m pytest -q -o addopts='' -m "not guest"`
- `python -m pytest tests/app -o addopts='' -q` (includes
  `tests/app/test_unified_workspaces.py`: 26 tests covering projection,
  refusal/static-only, authoring request/result, human approval/replay/
  invalidation, duplicate/concurrent start, cancel/timeout, real GUI run +
  Jobs CLI parity, persisted OutcomeV2 states, legacy separation, H11 ordering,
  auth/CSRF, forbidden imports and UI assets)
- `python scripts/check_modules.py --base p0/gui-umbrella --labels module:gui`
