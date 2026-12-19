# P0-09-3 Research/Evidence Script Execution Boundary

**Status: docs + minimal code guard PR (branch p0/p0-09-research-boundary). Classification and isolation audit; no product/Jobs/Apply/Verifier behavior or contract changed. Not a PASS for P0-09 overall; P0-09-1 stack, P0-09-2 D1 decision (DECIDED by M1 2026-12-18; signed-verifier implementation pending), P0-09-4 replay test remain separate.**

- Date: 2026-12-18 (Asia/Singapore).
- Source audit: #383 P0-09 cross-module audit; #387 threat model (D1 DECIDED by M1 2026-12-18; Ed25519/domain-separated canonical payload; signing implementation pending); ChatGPT P0-09-3 instruction.
- Scope: scripts/run_auto.py, scripts/live_evidence.py, pipeline/repair/mechanisms.py (plus its only consumer scripts/evolve_corpus_run.py).

## 1. Per-entry classification and call-chain evidence

| Entry | Classification | Call chain / outputs | Formal consumption? | Decision |
|---|---|---|---|---|
| scripts/run_auto.py | OFF-LINE research/evidence orchestrator; not a product execution entry | CLI --fixture/--crash-context/--planner/--verify; localise -> template/live planner -> apply_guard_plan directly (also reapply) -> static/guest verification -> writes out_root (default var/run-auto/<fixture>) auto-report.json, plan.json, formal-certificate.json (guard-safety sidecar, explicitly not V0-V5 verdict), candidate.elf/edit-manifest via apply; no approval record, no OutcomeV2/EvidenceBundle/ReleaseEnvelope; never writes formal task dirs unless caller points --out there | No product consumer: app/workspaces, pipeline/jobs, pipeline/verify, ReleaseEnvelope do not read var/run-auto/auto-report/plan/candidate from this script; cloud/evidence layers consume via separate harness | Retain research ability; add formal-root guard + research marker; no product migration needed |
| scripts/live_evidence.py | OFF-LINE evidence helper (host-side apply for model-authored plan) | CLI --fixture/--plan/--finding/--out; calls apply_guard_plan directly; writes candidate/edit-manifest in --out and apply-summary.json; never executes ELF; no approval record, no OutcomeV2/EvidenceBundle/ReleaseEnvelope, no verified/SUPPORTED generation | No product consumer; formal task artifacts live under var/artifacts/<job_id> and var/tasks, not apply-summary; never reads apply-summary | Retain; reject formal output roots + marker; no product migration needed |
| pipeline/repair/mechanisms.py | RESEARCH/evolve adapter library, not an entry point | Uniform mechanism -> apply envelope over apply_plan/prepared_apply; grep shows imports only scripts/evolve_corpus_run.py and tests/repair; no app/pipeline.jobs/pipeline.verify imports; returns honest null verdict (no verified/SUPPORTED/Release); no approval concept | None; formal GUI/CLI/Verifier/Jobs do not import it | Do not modify repair module in this PR; guard its only consumer script (evolve_corpus_run.py) and mark outputs research-only; no product contract change |
| scripts/evolve_corpus_run.py (consumer) | OFF-LINE corpus evolve research tool | Calls pipeline.repair.mechanisms.apply_mechanism; writes out_dir (default var/corpus-run) trajectory/gate-result/ledger/summary + ledger_out (default var/ledger.json); no OutcomeV2/EvidenceBundle/Release; not product entry | No product consumer | Add formal-root guard + research marker; retain experiment |

Direct low-level apply call sites (grepped): scripts/run_auto.py (apply_guard_plan), scripts/live_evidence.py (apply_guard_plan), scripts/evolve_corpus_run.py -> mechanisms.apply_mechanism -> apply functions, scripts/demo_multiclass.py (demo helper, not in scope; no formal consumer), tests. Product GUI execution path is app/workspaces -> scripts/run_task.py -> public Jobs execute-s1 (now approval-enforced by P0-09-1 stack #384/#385/#386), which does not call these research scripts.

## 2. Minimal implementation in this PR (module:infra)

- New scripts/research_boundary.py:
  * FORMAL_OUTPUT_ROOTS = var/artifacts, var/tasks, var/events, var/outcomes.
  * ensure_research_output_path(repo_root, path): resolves target (including symlinks) and rejects equality/containment under formal roots with ResearchBoundaryError(research_output_inside_formal_root); research dirs (var/run-auto, var/corpus-run, var/research) and external temp dirs remain allowed.
  * research_marker(): artifact_use=research_only, research_only=true, formal_verified=false, release_authorized=false.
- scripts/run_auto.py: guard out_root (main and run; default var/run-auto or --out); adds research_marker fields to summary/auto-report; catches ResearchBoundaryError -> exit 2 error JSON.
- scripts/live_evidence.py: guard args.out before apply; adds marker fields to apply-summary.json; catches -> exit 2.
- scripts/evolve_corpus_run.py: guard --out and --ledger-out; adds marker fields to returned prints; catches -> exit 2.
- No edits to pipeline/repair/mechanisms.py, Apply, Verifier, Jobs, app, schemas or contracts; no signature policy changes (D1 decided; implementation pending); no replay/model changes (P0-09-4); no #275/provider capture changes.
- docs-only plus guard code; research scripts keep existing experimental capability.

## 3. Negative tests (tests/scripts/test_research_boundary.py)

- research_marker exact non-formal values (formal_verified=false, release_authorized=false, artifact_use=research_only).
- Formal output roots rejected for var/artifacts/<job>, var/tasks, var/events, var/outcomes; symlink into var/artifacts rejected; research dirs and external tmp allowed.
- scripts/live_evidence.py with --out under var/artifacts exits 2 research_output_inside_formal_root and writes nothing.
- scripts/run_auto.py with --out under var/artifacts exits 2 research_output_inside_formal_root before any fixture/crash read or auto-report write.
- scripts/evolve_corpus_run.py with --out under var/artifacts exits 2 research_output_inside_formal_root and writes nothing.
- Formal consumers do not reference research output paths/markers: app/workspaces.py, pipeline/jobs/__main__.py, pipeline/verify/two_proof_gate.py contain none of var/run-auto, auto-report.json, apply-summary.json, var/corpus-run, research_only, artifact_use; OutcomeV2/EvidenceBundle/ReleaseEnvelope schemas contain no research marker properties and additionalProperties=false where declared.
- scripts/research_boundary.py imports no pipeline modules.

Run: ruff check (all passed); pytest tests/scripts/test_research_boundary.py -> 7 passed; pytest tests/scripts tests/evolve -> 247 passed.

## 4. Boundary assessment and residuals

- Product execution entries: none of the three entries is a product path; they require no approval and cannot write formal roots after this guard. Research outputs are explicitly marked non-formal and cannot be upgraded by schema/formal consumers; formal GUI/CLI/Verifier/Release paths still consume only formal OutcomeV2/EvidenceBundle/ReleaseEnvelope under var/artifacts/var/tasks (P0-09-1 approval enforcement stack closes the Jobs execution boundary separately).
- Residuals:
  * Research markers are advisory fields on research artifacts; they are not a cryptographic authenticity mechanism (D1 requires signed verifier evidence; implementation pending).
  * Guard protects formal roots under this repository; an operator pointing --out at an external deployment's formal store is not detectable; docs/deployment policy must restrict research tools to research output roots.
  * pipeline/repair/mechanisms.py remains a research-only library (no product imports); if future product code imports it, module/import boundary review plus a new boundary test are required.
  * scripts/demo_multiclass.py and other demo/evidence helpers not in this PR scope; no formal consumer found; follow-up classification if they remain in delivery scope.
  * P0-09-1 stack (#384/#385/#386) not merged; P0-09-2 D1 decided by M1 2026-12-18, signed-verifier implementation pending; P0-09-4 replay transport test next; P0-09-3 remains OPEN until current-head CI/approval/final-head review.

No self-approval/merge; no production Verified/SUPPORTED/Release claim.
