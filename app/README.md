# `app` - FastAPI + Jinja GUI

> **S1 shell:** the v1.2.2 conversation UI is copied unchanged under
> `app/static/ui/` and served by `app.main`; S2 adds a read-only frozen-fixture
> intake/approval dialog. See
> [`STATIC-SHELL.md`](STATIC-SHELL.md). The plan is
> [`docs/gui/conversation-console-plan.md`](../docs/gui/conversation-console-plan.md).
# `app` - FastAPI + Jinja GUI

Owner: M2 (`gui` module). Gate: G4.

## Guided repair intake (issue #144)

The repair entry lives inside the conversation dialog, not in a separate
console: the chat composer runs a guided four-step intake (binary detection →
case files → defect class → execution backend) and then walks the five-stage
pipeline and renders the verdict card and evidence chain from persisted JSON.
There is no `/console` page — the route returns 404 — and the GitHub connection
plus self-evolution (evolve) live in the Settings flyout. See
`../docs/plan/21-gui-upgrade.md` for the design basis (superseded for the
surface, see the note there) and `../docs/plan/25-integration-design.md` for the
backend/self-learning direction. The GUI never computes a verdict.

## Surfaces (three)

Welcome / Conversation / Archive are the three served surfaces; the v1.2.2 four-screen wizard below is the historical reference.

1. **Task** - fixture identity, hashes, contract revision, run button.
2. **Analysis** - disassembly view, finding, AI plan card with assumptions and
   uncertainties, human approve control.
3. **Verification** - original vs candidate case table, 31/32 boundary, verdict
   banner.
4. **Evidence** - artifacts, hashes, downloads, limitations.

## Rules

- The GUI **renders persisted JSON**. It never computes a verdict, a pass rate or
  a success label. Any success label that originates in a template or route is a
  defect.
- `not_run`, `unverified`, `timed_out` and missing artifacts are shown verbatim.
- Chinese UI labels; data fields, hashes, JSON and verdict labels stay English
  ASCII.
- Reuse the archive's visual assets (`app/templates`, `app/static`) and adapt the
  routes; do not copy the old backend.
- The GUI does not import `pipeline.verify`, `pipeline.repair` or `pipeline.ai`.
- No client data, key or private log in the browser.

## G0 read-only data layer (issue #3)

The GUI renders persisted JSON; it does not import `pipeline.verify`,
`pipeline.repair` or `pipeline.ai`, and it never computes a verdict or success
label.

`app/loader.py` exposes:

```python
from app.loader import load

document = load("app/examples/example.json")
```

`load()` reads a regular JSON object below the repository data root. It rejects
absolute paths outside the root, `..` escapes, NUL bytes, non-`.json` files and
symlink escapes. A missing file raises `ArtifactMissing` so the presentation
layer can render `missing`, not success.

`app/render.py` is the shared honesty boundary for the future four screens. It
renders observation statuses verbatim, missing values as `missing`, and a
verdict only from a persisted `outcome`. `verified_against_stated_criteria`
never appears unless the persisted verdict contains it.

The four screens themselves remain deferred to #12. The schema field review and
the `not_run` items are recorded in `docs/gui/schema-review.md`.

## Capability registry view (P1-1, issue #300)

`app/capabilities.py` adds a read-only GUI view of the persisted capability
view (`CapabilityListViewV1`) produced from the contract-owned
`CapabilityProfileV1` registry (ADR-0016) via the analysis support-matrix
helper. It is capability metadata display, not a repair verdict: the GUI
imports no pipeline modules and computes no verdict or success label.

- Route: `GET /api/capabilities` (session required).
- Configuration: only `BDRE_CAPABILITY_VIEW_FILE` (default
  `var/capability-view.json`); no client-supplied path. The view file is
  produced by the analysis/service layer from the capability registry.
- A missing view file returns `ok=true`, `registry_configured=false` and an
  empty list (never invented capabilities). Malformed JSON or a view missing
  required `CapabilityListViewV1` fields returns `ok=false` with
  `unreadable_capability_view` / `invalid_capability_view` errors and an empty
  capability list.
- Views are validated fail-closed against the self-declared trust boundary:
  every persisted view must include `dependency_versions_provided=true`,
  `dependency_snapshot_complete=true`, a SHA-256
  `dependency_snapshot_sha256`, `evidence_trust="self_declared"` and
  `independent_verification_required=true`, with counts matching row statuses
  and a non-empty `now` when configured. Any row claiming
  `supported=true` or status `SUPPORTED` is rejected with
  `supported_claim_without_independent_verification` /
  `supported_status_without_independent_verification`; no support claim can be
  rendered in this P1-1 slice.
- Each row renders capability id/version/hash, derived and stored status
  (never `SUPPORTED` in this slice), `supported` (false), reasons,
  certification version, `valid_until` expiry, `revoked_at`, known
  limitations, declaration summary, evidence counts, reference kinds and
  dependency snapshot metadata.
- The rendered page/workspace integration into the unified four-workspace UI is
  follow-up after #283 merges; this slice provides the read-only API and
  fail-closed data shape.
