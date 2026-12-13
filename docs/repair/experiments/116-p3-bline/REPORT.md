evidence-level: static-only
# P3 #116 B-line regression availability

| input | requested | available | bucket | reason |
|---|---:|---:|---|---|
| store-kind templates | 8 | 0 | unmeasured | `corpus_missing` |
| sudo PIE case | 1 | 0 | unmeasured | `corpus_missing` |

Frozen B-line manifest: 41 Juliet cases, 41 compiled, 0 PIE/ET_DYN.
sudo candidate rows: 1 (status ['reference-only']); no vendored PIE ELF.

## Four-bucket distribution

| verified | rejected | unsupported | unmeasured |
|---:|---:|---:|---:|
| 0 | 0 | 0 | 9 |

No case was fabricated to fill the requested 8+1 inputs; the missing
corpus is the honest result.  No guest execution and no verdict.
