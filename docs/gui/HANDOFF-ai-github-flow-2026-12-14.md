# Handoff to M2: temporary AI + GitHub UI and flow (2026-12-14)

**From:** lead (M1)  
**To:** M2 / @huajinyao (GUI + thin API)  
**Status:** temporary demonstration implementation on a demo branch, not a
production design and not ready to merge as-is.  
**Purpose:** use this branch, its screenshots and its evidence as the reference
for the next production UI iteration.

> **Scope correction (2026-12-18, from the lead):** the final product target is
> **AI guard + GitHub cloud execution for ALL 7 runnable fixtures**. The
> null-deref-only AI path and the signed/template plans are temporary demo
> placeholders, not the final UI reference and not the final product flow.
> Tracking issue for the backend generalisation:
> [#353](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/issues/353).
> M2's UI must be designed for the all-fixtures AI path; do not build the final
> flow around the signed/template simulation.

## 1. What exists

Branch: `demo/cloud-all-2026-12-14` (17 commits ahead of `main`, last commit
`d4112c4`).

The branch makes the **main conversation** the surface that completes the whole
repair path. The archive has manual buttons too, but the archive is no longer
the primary path.

The reference flow for `null-deref-01` is:

```text
/ui/chat/
  upload ELF + case files (cases may be added one at a time)
        |
        v
  one plan card: "AI 守卫 + GitHub 云执行"
        |
        |  click = approve + decision + start
        v
  POST /api/tasks/{id}/start
        |
        v
  scripts/run_task_full.py
    1. app.ai_author.start: 3 live provider calls -> FixPlanV3 + candidate
    2. repair: apply_plan --finding (host-side, no ELF execution)
    3. app.cloud.start/status: push demo/e2e-gui-<task>-<time> -> GitHub Actions
    4. download observations + verdict; write journal events
        |
        v
  chat renders audit_runs, verification, verdict
```

In the **temporary** implementation, other fixtures still use the frozen signed
plan (stack) or the template plan, apply it on the host, and execute/verify on
GitHub. That is a placeholder. The **target** is that every runnable fixture
goes through live AI authoring and then GitHub cloud execution; see issue
[#353](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/issues/353).
No WSL or Lima is used by the chat path.

## 2. Reference UI screenshots

Copied into this branch:

- [`screenshots/task-ai-author-2026-12-14.webp`](screenshots/task-ai-author-2026-12-14.webp)
  — archive task detail showing `AI 计划：deepseek-flash · runs 3 · <plan sha>`
- [`screenshots/task-cloud-run-button-2026-12-14.webp`](screenshots/task-cloud-run-button-2026-12-14.webp)
  — archive manual buttons (`AI 生成守卫`, `云执行`, `开始修复`)
- [`screenshots/archive-verified-list-2026-12-14.webp`](screenshots/archive-verified-list-2026-12-14.webp)
  — archive list with verified tasks
- [`screenshots/task-verified-detail-2026-12-14.webp`](screenshots/task-verified-detail-2026-12-14.webp)
  — VerdictV1 + the three SHA-256 values

The primary surface is the conversation page, not the archive. The archive
buttons are kept as a manual re-run/review path.

## 3. File map of the temporary implementation

UI (`app/static/ui/chat/`):

- `chat-task.mjs`
  - `submitPayload`: for `null-deref-01` replaces the plan cards with one
    `ai-live-full` option (`AI 守卫 + GitHub 云执行`).
  - `submitCases`: accumulates `chat.pendingCases`; parses each JSON's
    `valid/regression/correct` and `invalid/poc/crash/error`; when both classes
    exist it submits all accumulated files. Missing class is messaged instead
    of submitting a `cases_incomplete` request. This is the one-by-one upload
    behaviour.
  - `decide`: for a null-deref full-cloud task it sets
    `chat.auditMode = 'live'`, `chat.planOrigin = 'live_model'`, skips the
    template `/g4/select`, and calls approve -> decision -> start.
  - `plan_origin` event fields now emit `live_model` for this path (previously
    they were derived from `chat.auditMode === 'template'` and emitted
    `human_template`, which produced the false "计划来源：人工模板" notice).
  - `sendFixture` copy and default fixture were changed to the AI path.
- `chat-view.mjs`
  - `binary_ready` for `null-deref-01` says "AI guard + GitHub", not "template".
  - `g4_actions`/Try-demo passes `null-deref-01` explicitly.
- `chat-app.mjs`, `chat-copy.mjs`
  - default demo fixture is `null-deref-01`; default option label is
    "AI + GitHub cloud".
- All chat modules have cache-busting `?v=...` query strings; they were bumped
  for each change. Do not forget this when editing modules in-place.

Archive (`app/static/ui/workbench/`):

- `g4task.mjs`: `AI 生成守卫`, `云执行`, `开始修复` buttons;
  displays `AI 计划` / cloud status; the start button calls approve + decision
  + start.
- `api.mjs`: `authorPlan`, `approveStart`, `cloudRun`, `cloudStatus`;
  `toArchiveJob` carries `selectedPlan`, `liveAudit`, `aiAuthor`, `reviewDigest`.

API / data layer (`app/`):

- `api.py`
  - `POST /api/tasks/{id}/ai-plan`
  - `POST /api/tasks/{id}/cloud-run`, `GET /api/tasks/{id}/cloud-run`
  - `/start` now always spawns `scripts/run_task_full.py`
  - `GET /api/tasks/{id}/audit` is registered twice (pre-existing trap).
- `ai_author.py`: validates task + key, spawns `scripts/gui_live_plan.py`,
  writes `var/ai-plans/<task>/` and `var/ai-artifacts/<task>/`; does not write
  `var/artifacts/<task>/` because the runner's apply step refuses to overwrite
  an existing candidate.
- `cloud.py`: chooses artifacts from `var/artifacts` then `var/ai-artifacts`,
  passes schema 1/2 to the GitHub bridge, polls, collects artifact.
- `g4.py`: probe temp directory moved under `var/tmp` (Windows sandbox ACL).

Host worker / GitHub bridge (`scripts/`):

- `gui_live_plan.py`: runs `scripts/run_auto.py --planner live --verify static`
  3 times, records all runs, selects the first schema-valid + compiled plan.
- `run_task_full.py`: the default console worker.
  - null-deref: live AI author.
  - stack: selected/signed plan, `apply_fixplan`.
  - other schema-2: selected/template plan, `apply_plan`; for
    `dsl_site_guard` template plans it compiles the frozen
    `fixtures/<id>/cases/template-guard.json` through `apply_guard`.
  - then `cloud.start/status`, writes `plan_update`, `audit_runs`,
    `verification`, `run_end`.
- `github_cloud.py`: GitHub API bridge. The token has Contents:write but
  **not Actions:write**; `workflow_dispatch` returns 403. The trigger is a
  branch push `demo/e2e-gui-<task>-<time>` from base
  `demo/cloud-all-2026-12-14`; polls Actions runs and downloads the
  `demo-evidence` artifact. The artifact redirect must not forward the bearer
  header.

Cloud workflow (`.github/workflows/demo-e2e.yml`):

- on push to `demo/e2e-**`; runs original + candidate with
  `guest/run_cases.py` on `ubuntu-latest`;
- verifier branch: schema 1 -> legacy `pipeline.verify.verdict` with
  contract/cases; schema 2 -> `--fixture-dir`;
- verdict gate fails the job unless `verified_against_stated_criteria`;
- uploads observations/verdict/environment as `demo-evidence`.

V4 verifier:

- `pipeline/verify/checks.py` adds `_inline_copy_guard` for the AI-authored
  inline `rep movsb` shape (boundary compare == max_valid, no earlier call to
  the copy target, contract `invalid_stderr` message, write(2)/exit(1)).
- `tests/verify/test_inline_copy_guard.py` (6 tests).
- The open structural question is issue
  [#243](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/issues/243).
  V4 is still bounded pattern recognition; a new AI shape may be `not_run`.

## 4. Flow behaviour M2 should copy

1. **The main chat is the product.** Do not make the user go to the archive to
   find the AI/cloud/verdict actions.
2. **One plan card for the AI path.** No three-plan human rubric in the main
   flow. Three calls are a reliability record (`audit_runs`), not three cards
   for a human to grade.
3. **Case intake accumulates.** Selecting a valid file first must not submit
   immediately; it should report what is still missing. Submit when both
   classes exist. Separate files, one combined file, or multi-select all work.
4. **Plan origin is explicit.** Live path emits `live_model`; the template
   warning must not appear when the AI actually ran.
5. **Show the evidence chain in the chat**: 3 audit runs, cloud branch/run URL,
   verdict, `approved/decision/start` journal. Do not hide `not_run` or
   `unverified`.
6. **Rejected/unverified is a normal result**, not a UI error. A bad AI guard
   can be rejected by the cloud verifier; render it as the verdict, not as a
   crash.
7. **Cache-bust modules** when editing static files.
8. **The host never executes the ELF.** The cloud runner does; the verifier
   writes the verdict; the GUI only renders persisted JSON.

## 5. Do not merge the demo branch as-is

These are demonstration shortcuts that M2 should turn into production design:

- AI authoring is temporarily wired for `null-deref-01` only; other fixtures
  still use the signed/template plan and do not call AI. **This is not the
  final target**: all 7 fixtures must use live AI guard authoring + GitHub
  cloud (#353).
- `BASE_BRANCH = "demo/cloud-all-2026-12-14"` is a hard-coded demo branch.
- `var/assistant.key`, `var/github.token`, `.tmp/ca-bundle.crt` and the
  Actions push trigger are environment-specific.
- `run_task_full.py` imports `app.ai_author`/`app.cloud` directly; look at the
  module ownership and the journal/event contracts before merging.
- The demo branch mixes `module:gui`, `module:verify`, `module:infra`,
  `module:repair`, `module:contract` changes and is 17 commits ahead of main.
  It must be split into per-module PRs with the normal labels, tests and
  review; do not merge the whole branch.
- The current prompt/plan selection is first schema-valid + compiled plan, not
  "the model ranks its own plans". If a plan fails the cloud verifier the run
  is `rejected`; there is no automatic fallback to the next of the 3 runs yet.
- The temporary approval gate is: clicking the plan card is the proceed; the AI
  plan is authored after that click. M2 should decide whether the production
  UI shows the AI plan for review **before** applying it. Recommended: show
  the plan + run it only after a second confirmation; do not silently apply.
- The `demo-lab/` runbook and evidence bundle are outside this repo on the
  demo machine. The issue created for M2 contains the same summary and links.

## 6. Evidence (2026-12-14)

7/7 fixtures verified through GitHub cloud:

| fixture | plan | run |
|---|---|---|
| null-deref-01 | live AI FixPlanV3 | https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/actions/runs/49194941344 |
| stack-overflow-01 | signed G2 | https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/actions/runs/49197503114 |
| format-string-01 | template | https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/actions/runs/49197584992 |
| heap-overflow-01 | template | https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/actions/runs/49199158386 |
| use-after-free-01 | template | https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/actions/runs/49199232977 |
| over-read-01 | template guard | https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/actions/runs/49199600031 |
| double-free-01 | template | https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/actions/runs/49199311909 |

AI inline-copy shape after the V4 fix:
https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/actions/runs/49198953878

All verdicts are `verified_against_stated_criteria` (V5 may be `not_run` for
the template/cloud path; that is reported, not hidden). This is a controlled
7-fixture scope, not a general repair claim.

## 7. Acceptance checklist for the production UI iteration

- [ ] Main conversation completes upload -> AI -> GitHub execution -> verdict
      with no visit to the archive required.
- [ ] **All 7 runnable fixtures** use the AI guard + GitHub cloud path as the
      default; signed/template is not the default and is labelled only as
      legacy fallback (#353).
- [ ] No live AI path renders "human template / no AI audit"; plan origin is
      `live_model`.
- [ ] Case intake accepts valid and invalid files one at a time and only
      submits when both classes exist.
- [ ] Audit card shows 3 live runs and the selected AI plan; no human rubric
      in the main flow.
- [ ] Cloud run link and verdict are visible; rejected/unverified render
      honestly.
- [ ] AI plan review decision is written down (recommended: review before
      patch) and the flow matches it.
- [ ] Module-scoped PR(s) with normal labels/tests, not the demo branch.
- [ ] V4 shape gap is tracked by #243; the UI does not promise "always
      verified".
