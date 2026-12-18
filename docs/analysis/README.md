# Analysis notes

Owner: M4 (`analysis` module). Gate: G2.

Contents: disassembly design, function slicing, source-separation tests and the
`DisassemblyViewV1` examples.

P1-1 (#300): [capability-support.md](capability-support.md) documents the
fail-closed matching, selection and support-matrix helpers that consume the
contract-owned `CapabilityProfileV1` (ADR-0016).

Rules: deterministic extraction only; no model call; no source path or source
text in the view.
