evidence-level: static-only
# P3 #116 B-line regression availability

| input | requested | available | bucket | reason |
|---|---:|---:|---|---|
| store-kind templates | 8 | 1 | unsupported/missing | `site_not_nop_padded` / `insufficient_cave_space` |
| sudo PIE case | 1 | 0 | unmeasured | `corpus_missing` (no exact site; ET_EXEC) |

Frozen B-line manifest: 41 Juliet cases; live-summary store-kind cases: 1 (7 requested templates absent).

## Store-kind probe

| case | site | bytes | decoded | NOP padded | cave | reason |
|---|---|---|---|---|---|---|
| juliet-cwe121-CWE129_fscanf-01 | 0x4012be | `8b45f84898c74485d001000000c745fc` | mov-load/3 | False | None | `site_not_nop_padded` |

## Four-bucket distribution

| verified | rejected | unsupported | unmeasured |
|---:|---:|---:|---:|
| 0 | 0 | 1 | 8 |

## M1 decisions applied (2026-12-13)

- ET_DYN/PIE is in P3 scope, gated and default-off.
- Acceptance: static compile + schema-valid manifest + repair-side
  certificate; V4/guest stays not_run/unverified.
- Gating flips only after M3 accepts P1 frame and P2 ET_DYN on synthetic
  AND real prepared cases.
- sudo source/licence/exact site is M1/M4-owned; stays unsupported.

The one recorded site decodes as the store case's local load and is not
NOP-padded; the executable segment has no zero cave >= 300 bytes.  A
5-byte E9 redirect cannot be inserted without changing the fixture, so
no manifest is fabricated.  The sudo binary has no exact site and is
non-PIE.  No guest execution and no verdict.
