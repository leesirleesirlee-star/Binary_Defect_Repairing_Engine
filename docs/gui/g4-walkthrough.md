# G4 end-to-end console demo (M2, 2026-11-23)

The G4 gate asks for the §2 conversation on the real fixture through the
console: upload → analysis → selectable repair contracts → repair → repaired
output.  This document records how the console achieves it and how to reproduce
it.  The console reuses the existing v1.2.2 shell and background/motion code;
only the input, run and output behaviour and their copy changed.

## What the user does

1. Open <http://127.0.0.1:8124/ui/chat/> (fixed URL console).
2. Attach the binary with **添加二进制文件 / Attach binary**
   (`fixtures/stack-overflow-01/vuln.elf` for the frozen fixture demo).
3. Attach the oracle cases with **添加用例文件 / Attach case files**.  Each file
   is a JSON object `{"valid": [...], "invalid": [...]}` (or plain lines; file
   names containing `poc`, `invalid`, `crash` go to the PoC bucket).  The console
   records file names and SHA-256 values; it never executes the uploaded ELF on
   this host.
4. The chat analyses the ELF (`pipeline.analyze`, child process) and shows the
   finding plus **three repair contracts derived from it**:
   - **方案 A · 尾部守卫跳板（G2 已批准计划的策略）** – redirect the copy call to a
     guard stub in the reserved code tail; valid input ≤ 31 bytes (the frozen
     contract's `max_valid_input_bytes`, capacity 32 includes the terminator)
     passes through, invalid input gets the fixed error and exit 1.  Implementable.
   - **方案 B · 调用点内联长度检查** – rejected: `insufficient_code_space`
     (moving instructions exceeds the MVP2 edit budget).
   - **方案 C · 入口处提前拒绝超长输入** – rejected: `behaviour_change_risk`
     (changes valid-input behaviour).
5. The chat narrates the signed G2 record (3 runs, schema validity, scores,
   `proceed`, selected plan) before the choice.  Selecting a contract with
   **选择此修复契约 / Select this contract** binds that **signed** G2 decision —
   it does not re-run the audit or take a new vote.  The console then approves the
   frozen binding (`review_binding_digest`), persists the decision reference,
   stages M3's guest observations, and starts the real runner
   (`collect → freeze → analyze → audit(skipped: satisfied_by_signed_g2) →
   decision → repair → verify → export`).
6. The final assistant message renders the persisted `VerdictV1` word
   (`verified_against_stated_criteria`) and three downloads:
   `candidate.elf`, `edit-manifest.json`, `verdict.json`.  Nothing in the chat
   computes or edits the verdict.

## Run projection (right pane)

The v1.2.2 execution-detail architecture is preserved: the 4-milestone
**修复进度** card, the **运行概览** card, the **Route A/B** lanes, and each lane's
own run monitor.  In task mode their content is fed by the signed G2 record and
the runner journal, not by a client checklist:

- milestone states come from G2 binding → run start → repair/verify stages →
  persisted verdict;
- overview shows the selected contract scope plus signed-G2 rows (audit,
  decision, plan/contract hashes);
- **Route A** carries the selected G2-approved contract, its three checkpoints,
  the current-run monitor inside the lane (the monitor card carries the runner's
  eight-step statuses, including `skipped` + `error.code`);
- **Route B** keeps the alternative contracts as `not_run`, with the refusal
  reasons;
- the lane monitor is scoped strictly to the current task: one run card, no
  historical archive runs.  It is driven by the same
  `GET /api/tasks/{id}/journal?after_seq=` source as the chat, polled every 400 ms
  until `run_end` (the old SSE path could stop after its first batch); the
  eight steps and the detailed event log therefore finish live, without a page
  reload.  The event log is collapsed by default and shows the full persisted
  journal when opened (`#seq · type · step · payload · source`).  Header
  count/phase come from `plan_update` and `run_end` (`7 / 8`,
  `已结束 · completed`).

The conversation presents the generation as cards (analysis, signed G2, live
8-step run progress, final outcome with download tiles) with a short entrance
animation; reduced-motion preference disables the animation.  The
`g4-execution-journal.png` screenshot is captured from a live run (no reload):
one current-run card, all eight steps with `审计 已跳过`, and the full journal on
demand.  Legacy preview data is still available under `?preview=1`.

## G4.1 live AI audit (additive)

The signed G2 replay remains the default.  A new mode switch in the chat offers
**回放已签 G2 / AI 现场审计**:

- `POST /api/tasks/{id}/audit/live` spawns the merged `python -m pipeline.audit`
  CLI in the API host with the provider key only in the child environment
  (10-minute timeout, idempotent; `409 audit_no_provider` / `audit_running` /
  `audit_unsupported`). The CLI runs `--runs 3` sequentially, writes the
  contract `summary.json` (including `prompt_sha256`) and the raw records.
- `POST /api/tasks/{id}/audit/signed` leaves live mode and resets the task to
  the signed-replay starting point before any run; a started run is refused.
- `POST /api/tasks/{id}/audit/guest` persists `{"enabled": bool}` so the UI
  checkbox and the runner share the same `live_guest` value.
- `GET /api/tasks/{id}/audit` returns the mode, live status and the three run
  records; no key/provider data is stored in the snapshot, journal or UI;
- `POST /api/tasks/{id}/plan` records `selected_plan` (path, file/canonical
  SHA-256, source/run index) and appends the human `user_response` with
  `kind: plan_selection` (no new event type).  It validates the plan against the
  frozen edit budget and rejects unknown plans/unsupported binaries.  Approval then binds `approval.plan_sha256`; a missing binding is
  refused with `plan_not_approved`;
- the UI shows 1/3…3/3 progress, three plan cards (schema/critical errors/
  canonical hash), selection, a **现场 guest 验证** toggle and the truthful
  fallback badge.  It never computes a plan or verdict client-side.

`docs/gui/screenshots/g4-live-audit.png` shows the mode switch;
`g4-live-audit-fallback.png` shows the honest no-provider/child failure path and
the retained signed replay.  The live plan cards are covered by fake-child
backend tests.  Actual live end-to-end execution depends on the audit CLI
summary flags (#61) and the runner/live-guest stages (#64); until those land the
UI reports the stable failure code and keeps the signed replay available.

## AI-hosted assistant (G4)

The chat is now AI-hosted by a real DeepSeek-compatible client injected in the
API host (`app/assistant_client.py` -> `app.api.ASSISTANT_CLIENT`):

- the provider key is loaded inside the host process; the client uses the same
  curl config-file path as the key test, so the key is never in argv, the task
  snapshot, the journal, logs or the browser;
- user follow-ups after a task exists call
  `POST /api/tasks/{id}/assistant` with the persisted task/journal context and
  render the validated reply plus only the allowed action chips;
- the header badge states the truth: **AI 助手 · llm** when the provider reply is
  accepted, **确定性回退** when the key is missing or the provider/JSON fails, and
  **AI 未接线** when no client is injected;
- the assistant is chat text only: it never starts/approves/decides, never writes
  a plan or a verdict, and its text is never evidence; the deterministic engine
  still owns every action and the runner remains authoritative.

The real provider path was exercised live (header `AI 助手 · llm`, follow-up
answered from persisted task facts); without a key or on provider failure the
same flow completes with the deterministic badge.  Screenshot:
`screenshots/g4-ai-chat.png`.

## What is real in the demo

- The repair starts from the signed G2 plan (`docs/audit/fix-plan-v1.json`) and
  applies it to the frozen fixture (`705ab929…`) — the same path M5/M3 signed.
- Repair and verify run through the merged runner (#48/#52) as child processes;
  the console does not import a pipeline module and does not execute the ELF.
- Verify uses M3's frozen guest observation file
  (`docs/plan/evidence/g3/observations-candidate-wsl2.json`, hash `bb02d3d6…`);
  candidate identity is `c010c006…`, the signed G3 candidate.
- The persisted verdict hash matches the G3 record
  (`51f29be5…` canonical hash) and the criterion table reports 9/9 coverage.

## Honest limits

- The deterministic patcher in MVP2 only applies signed plans to the frozen
  fixture.  Uploading a different ELF is analyzed read-only; when the analyzer
  cannot build a supported finding it returns `analysis_status =
  no_supported_finding` (not a generic `analysis_failed`) and the chat explains
  the scope + offers a one-click **试用示例 / Try the demo** action that uploads
  the frozen fixture and runs the full repair.  That is a refusal, not a
  fabricated success: `screenshots/unsupported-scope.png` shows the explanation,
  `screenshots/demo-from-scope.png` shows the signed demo verdict reached from
  that action.
- The uploaded oracle cases are recorded as part of the task evidence; the
  MVP2 verifier compares the candidate against the frozen contract/corpus and
  M3's guest observations.  Arbitrary on-host case execution is out of scope and
  stays in the guest.
- The demo's run ends `failed` in `run_end` only because the `export` stage is
  still `stage_not_wired` (honest terminal record); the persisted verdict and
  artifacts are complete and downloadable, and the console renders only the
  persisted verdict.

## Captured evidence

Screenshots (headless Chrome, 1440×900, zh-Hans):

- `screenshots/g4-plan-options.png` — analysis summary, signed G2 narration and
  three contracts; Plan A says the G2-approved strategy and 31-byte boundary.
- `screenshots/g4-repaired-output.png` — verdict `verified_against_stated_criteria`
  plus the three downloads.
- `screenshots/g4-execution-journal.png` — signed-G2 card, eight-step runner
  checklist (`audit skipped · satisfied_by_signed_g2`) and chronological journal.

Automated checks for this change:

```text
$ python -m ruff check .
All checks passed!
$ python -m pytest -q
all host tests passed (5 new G4 tests: upload/analysis/contracts, end-to-end
repair+verdict+download, refused contracts, unsupported binary, upload validation)
$ python scripts/check_modules.py --base origin/main --labels "module:gui,type:feat"
OK: every changed file matches the declared module
```

## Files changed

- backend: `app/g4.py` (upload store, analysis child process, contract
  derivation, task persistence), `app/api.py` (`/api/tasks/upload`,
  `/api/tasks/{id}/g4`, `/api/tasks/{id}/g4/select`).
- console: `app/static/ui/chat/chat-task.mjs` (the upload/select/repair engine),
  `chat-app.mjs` (binary + case-file inputs, auto-start), `chat-view.mjs`
  (contract choice rows, download links), `chat-copy.mjs`, `chat.css`.
- tests/docs: `tests/app/test_g4.py`, this walkthrough, two screenshots.


## Archive and settings (G1–G4 alignment)

- The archive (`/ui/`) now defaults to the live console task store (synthetic
  data remains available with `?preview=1`).  Every repair run is listed with
  its real status (`已验证` / `范围外` / `失败` / `草稿`) and opens a G4 detail
  view with the persisted `VerdictV1`, contract/original/candidate hashes, the
  selected repair contract, case counts and every downloadable artifact plus the
  run journal.
- The hero is reduced to the three file actions (no explanatory paragraph), all
  prompts now say 添加二进制文件与用例文件, and intermediate runner narration is
  removed from the conversation (the execution details/right panel carries the
  process).
- At the G4 delivery, Settings showed `BinaryRepair · MVP2` / capability stage
  `G1–G4`, the live DeepSeek provider state and current local-only note; the
  outdated legacy-entry links were removed. This is a historical snapshot: the
  shared Settings About now shows the General S1 architecture and marks G0–G4
  as legacy baseline (see `settings-parity.md`).
