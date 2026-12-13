# Integration design: cloud guest, async jobs, and self-learning in the customer flow

**Status:** design record (approved). **Owner:** M1. **UI implementer:** M2.
**Companion:** `docs/plan/21-gui-upgrade.md` (UI function spec),
`docs/plan/23-generality-path.md` (mechanisms + component generalisations).

## 0. Trust boundaries (recap, non-negotiable)

- The binary runs only on the guest, never on the host or in the browser.
- The provider key lives only on the host, never in the guest / browser / logs.
- The verifier is the only writer of the verdict; the UI renders it.

## 1. Cloud guest: GitHub Linux primary + placeholder backends

The execution backend is **GitHub Actions (ubuntu-latest, x86_64)** — the only real
backend today. A **Job API** abstraction sits between the UI/pipeline and the backend
so the backend is swappable without touching the UI:

```text
UI / pipeline  <-->  Job API  <-->  execution backend
   submit(files) -> job_id          |-- github-linux   (real, now)
   status(job_id) -> {state, stage} |-- managed-sandbox (placeholder)
   result(job_id) -> {verdict, evidence, artifacts}  |-- private-sandbox  (placeholder)
```

The placeholder backends (SaaS managed sandbox, enterprise private/air-gapped) are
**interfaces only** — defined, not implemented. GitHub Linux is the sole implementation.

## 2. Async job model

- State machine: `queued -> running -> done | failed`.
- `running` carries per-stage progress: crash-capture -> router -> AI-author -> patch
  -> verify (labels `host-AI` vs `cloud-guest`).
- Transport: SSE / WebSocket push (preferred) with long-polling fallback; progress is
  a state update, never fixed-interval polling.
- Artifacts: a signed URL / download endpoint for `candidate.elf` + `verdict.json` +
  `edit-manifest.json`.

## 3. Self-learning (evolve) integration: a single switch

One per-task switch: **"allow this task to feed self-learning"**, default **OFF**.

- ON  -> the task's failures pass through the evolve gate -> hypotheses -> ledger.
- OFF -> pure repair, no learning trace.

Team frozen-corpus batch runs default **ON**; customer data defaults **OFF**. The UI
shows only a global "N lessons accumulated" line + an expandable growth curve, both
read from the **shared** ledger — never customer-specific learning.

## 4. What "self-learning" actually is (honest definition)

It is **not** reinforcement learning and **not** fine-tuning. It is:

1. the AI summarises failures into structured hypotheses `{precondition -> behavior_change}`;
2. a deterministic gate accepts/rejects (held-out no-regression + contamination + cost),
   never model self-assessment;
3. accepted hypotheses accumulate into an external skill library (active/retired, growth curve);
4. future repairs retrieve and inject the relevant lessons into the prompt (in-context).

The model weights never change; the "learning" lives in an external, auditable memory.
Closest references: the Voyager skill library + falsification-gated self-evolution, i.e.
"in-context learning via external growing memory".

## 5. Efficiency, effect, and vs ML (honest comparison)

Evidence: Voyager's skill library lifts discovery ~3.3x over ReAct/AutoGPT and, without
it, the agent plateaus; a skill-library agent cuts interaction steps/tokens ~59% (SAGE);
SkillOpt gains ~+34 points over a no-skill baseline; the agent-adaptation survey
concludes **rule-based methods are more reliable than RL in deterministic tasks**.

| Dimension | skill-library + gate (ours) | RL / fine-tuning |
|---|---|---|
| sample efficiency | high (one failure cluster -> one lesson) | low (many trajectories, SFT->DPO->GRPO) |
| cost | low (no GPU, ~59% fewer tokens) | high (multi-stage GPU training) |
| deterministic-task reliability | higher (survey) | favours dynamic environments |
| safety / auditability | reversible, auditable, weights frozen | weights irreversible, reward-hacking risk |
| capability ceiling | low (accumulates existing ability) | high (can break the capability ceiling) |

Decision: for a deterministic, small-sample, must-be-auditable setting, the skill-library
+ gate is the right choice and avoids reward hacking on our verifiable reward. RL/fine-tune
is a separate, later battle only if we need to break the capability ceiling — it does not
fit the current trust/auditability constraints.

## 6. UI alignment for M2

- Upload -> progress (per-stage, `host-AI` / `cloud-guest` labels) -> verdict card ->
  evidence -> download.
- The self-learning switch sits in the upload/options area, default OFF, off the critical path.
- A global "N lessons" line + expandable growth curve in the header/settings, read from the shared ledger.
- Async progress via SSE / long-polling, never fixed-interval polling.
