# Grounded self-improvement: held-out gate + skill-library governance

**Status:** prototype infrastructure + offline historical replay, 2026-12-12.
**Owner:** M1/Lead. **Scope:** 12/14 acceptance; no external data, no model
self-training, no reward model.

## 1. The problem this addresses

The captain's review asked for a "the engine gets stronger with use" loop, but
also named the two known failure modes of recursive self-improvement:

1. **model collapse**: training only on self-generated data loses the tail;
2. **reward hacking**: the model learns to generate easier tests, so the score
   rises while capability falls.

The defence here is the same one the literature uses: keep a frozen, held-out
suite as *environment ground truth*, never show it to the proposal loop, and
gate every library change on measured results from the deterministic verifier.

## 2. Three layers of autonomy

| Layer | What grows | What gates it | Automation |
|---|---|---|---|
| L1 mandatory cases | failed sweep inputs become fail-to-pass reproducers | verifier; only fail-to-pass cases are kept | fully automatic |
| L2 attention points | AI-summarised lesson = structured hypothesis {precondition -> behaviour change} | held-out gate: no regression + no rate drop; later failure retires it | automatic + gate |
| L3 routing table / playbook | class -> repair-move rows | same held-out gate + M1 periodic audit (once per class, not per bug) | gate + audit |

The core anchor is the **held-out suite**: the self-improvement loop can never
read it; it is used only by the gate. This is what prevents "gets dumber but
scores higher".

## 3. Gate rules (deterministic)

The gate receives recorded results for the baseline engine and the candidate
engine on the same held-out cases, plus the mandatory cases extracted from the
sweep. It accepts a proposal only if **all** of the following hold:

1. no held-out case regresses (baseline repaired -> candidate repaired);
2. held-out repair rate does not decrease;
3. every mandatory fail-to-pass case from the sweep passes;
4. no held-out case id appears in the sweep (contamination check).

A rejected proposal is recorded; if it would have modified an *active* skill,
that skill is moved to retired skills with the rejecting revision. The library
therefore has route + critic + retire, not append-only drift.

Code: {{BT}}pipeline/evolve/gate.py{{BT}}.
CLI: {{BT}}scripts/self_improve.py{{BT}} ({{BT}}demo{{BT}} / {{BT}}gate{{BT}}).

## 4. Committed offline replay

The committed demo is deliberately labelled a **replayed historical backfill**,
not a live autonomous model loop:

- sweep records two failures: CWE-125 over-read and CWE-415 double-free;
- L1 extracts the mandatory fail-to-pass cases;
- the proposal adds two attention points + two routing rows;
- the held-out seven-class suite goes from **5/7 to 7/7**, so the gate accepts;
- a second, deliberately regressive proposal (drop the over-read guard) makes
  one held-out case regress; the gate rejects it and retires the active
  over-read skill.

Files under {{BT}}docs/plan/evidence/self-improve-2026-12-12/{{BT}}:

- {{BT}}heldout.json{{BT}} / {{BT}}baseline.json{{BT}} / {{BT}}candidate.json{{BT}} -- the frozen gate corpus;
- {{BT}}candidate-regressive.json{{BT}} / {{BT}}proposal-regressive.json{{BT}} -- the negative control;
- {{BT}}sweep.json{{BT}} / {{BT}}proposal.json{{BT}} -- L1 failures and L2/L3 proposal;
- {{BT}}gate-result.json{{BT}} / {{BT}}ledger.json{{BT}} / {{BT}}growth-curve.json{{BT}} / {{BT}}summary.md{{BT}} -- generated evidence.

Growth curve (held-out repair rate):

| revision | proposal | accepted | rate |
|---|---|---|---|
| 1 | add CWE-125/415 routes and skills | yes | 5/7 (0.7143) -> 7/7 (1.0) |
| 2 | regressive over-read change | no | 7/7 -> 6/7 (rejected; skill retired) |

This is a real historical change (the repo did add those two classes), but the
proposal/gate replay is offline: the gate infrastructure is the reusable part.

## 5. Reproduce

{{BT}}{{BT}}{{BT}}bash
python scripts/self_improve.py demo
# writes/refreshes docs/plan/evidence/self-improve-2026-12-12/{gate-result,ledger,growth-curve,summary}
python -m pytest -q tests/evolve
{{BT}}{{BT}}{{BT}}

The demo refuses to accept if the gate is expected to pass but does not; a
rejected negative-control proposal is required.

## 6. What is real and what is not

**Real / tested:** the gate, mandatory-case extraction, contamination refusal,
no-regression/rate rules, ledger revisions, retirement, growth curve; the
committed replay uses the repo's actual class expansion history.

**Not claimed:** a live model that rewrites its own library; a real-CVE
benchmark; a measured industrial improvement curve; "RSI solved". To turn the
prototype into a live loop, the sweep runner must execute the current engine on
a held-out-invisible corpus, proposals must be generated from real failures,
and the same gate must run before any route/skill enters the library.

## 7. Relation to the rest of the acceptance

This module does not change the V0-V5 verdict vocabulary or the local
acceptance result. It is an additional, offline-tested prototype that makes the
"gets stronger with use" claim falsifiable and auditable, and it is explicitly
bounded in the final report.
