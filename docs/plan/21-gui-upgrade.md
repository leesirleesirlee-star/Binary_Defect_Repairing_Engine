# GUI upgrade: from the manual task wizard to the autonomous repair console

**Status:** function-level spec (no visuals). **Planner:** M1. **Implementer:** M2.
**Companion:** `docs/plan/07-multi-class.md` (repair flow), `docs/verification-argument.md`
(verdict vocabulary), `docs/plan/13-verification-hardening.md` (verdict hardening).
> **Superseded for the surface (2026-12-13, PR #173):** the standalone `/console`
> page this plan describes has been removed. The three-file entry now lives in
> the chat conversation dialog as a guided four-step intake (binary → cases →
> defect class → execution backend); GitHub and self-evolution (evolve) live in
> the Settings flyout; the three surfaces are Welcome / Conversation / Archive.
> The pipeline projection, verdict-card and honesty rules in this plan still
> apply unchanged.

**Supersedes/absorbs:** #97 (render the model-authored guard), #122 (risk-note critic display).

## 0. Where the console sits (host vs cloud)

```text
host (analysis)  = UI entry + disassembly + router + AI authors guard + patch + verifier
cloud (GitHub Actions guest) = runs the binary (Valgrind) and returns observations
```

The console is the **host-side thin client**: it takes three files, triggers the
autonomous pipeline, and renders progress / verdict / evidence. It never executes a
binary and never writes a verdict — those are non-negotiable.

## 1. The problem with the current UI

The current console is the MVP2 **manual task wizard** (create -> select fixture ->
approve -> decide -> start -> verdict). That matches the old "a human at every step"
loop and is the opposite of the shipped autonomous flow ("three files in -> fully
automatic -> verdict"). It has many controls, most of them manual steps that are now
redundant.

## 2. Subtraction (remove or fold away)

| Current feature | Treatment | Reason |
|---|---|---|
| schema-1/2 multi-step wizard (create/select/approve/decide/start) | fold into one entry | replaced by the autonomous pipeline |
| hand-typed contract / PoC / defect-text forms | remove | replaced by the three-file input |
| manual approve / decide buttons | remove (keep in the expert drawer) | the verifier is the only writer of the verdict |
| fixture registry picker | move off the main surface | internal corpus; the user only cares about their own binary |
| G0–G4 gate evidence panel | fold into the evidence detail | not main-surface |
| template vs live route switch | make internal | the user should never see it |

## 3. Addition (new functions -> product capability)

| New function | Capability | Notes |
|---|---|---|
| three-file upload (binary + correct cases + failing cases) | new entry | drag-and-drop; pre-check ELF64 ET_EXEC and case format; reject PIE/no-symbol/no-cave upfront with a reason |
| pipeline progress view (5 stages) | autonomous repair | crash capture -> router classify -> AI authors guard -> patch -> verify; per-stage status; label host-AI vs cloud-guest |
| verdict result card | the judgement | six-word verdict + four metrics (correct cases, failing cases, certificate, scope) + **scope statement always present** |
| evidence-chain detail panel | verifiability | V0–V5 rows, the authored guard source, changed bytes, raw observations, hash chain |
| repair-package download | delivery | `candidate.elf` + `verdict.json` + `edit-manifest.json` |
| reject-feedback loop display | self-correction | on rejected, show "finding -> AI re-repair, round N/2"; budget exhausted -> unsupported explanation |
| explainability line | trust | "classified CWE-XXX -> repair move XXX" so the user sees why |
| cost transparency (optional) | commercial | tokens / seconds / rounds |
| self-improvement status (light) | selling point | one line "N repair lessons accumulated" + an expandable growth curve |

## 4. Fusion principles (clever, no rewrite)

1. **One entry, three views** (upload -> progress -> result + evidence); the old wizard
   folds entirely into them.
2. **An expert/audit drawer** holds the subtracted abilities (view contract, manual
   re-check, registry, gate evidence), collapsed by default — subtract without losing.
3. **Unified six-word vocabulary** (`verified` / `rejected` / `unverified` /
   `unsupported` / `error` / `not_run`); never render `not_run`/`unverified` as pass,
   never use an ambiguous "green = success".
4. **Scope statement always on the result card** — "verified against the frozen contract
   and corpus; not a proof of whole-program correctness". This is our trust asset.
5. **Reuse** the existing verdict renderer, evidence preview and label components.

## 5. Non-negotiable rules the UI must uphold

- The UI renders the verdict; it never decides it (the verifier is the only writer).
- The model's explanation and the risk note are untrusted display data, always labelled.
- Missing evidence is shown as "unverified / not_run", never as success.
- The provider key and any client binary never pass through the browser or the UI.

## 6. Relationship to existing issues

- #97 (render the model-authored guard) -> absorbed into the evidence-chain detail panel.
- #122 (risk-note critic, M2) -> absorbed into the verdict card as a labelled
  "untrusted reference" note.
