# Wave 5A archive — current-state mapping (2026-12-23e)

**Status:** Additive current-state index for PR #417; historical archive and raw evidence bytes remain unchanged. This document is an index/mapping, not an approval, M1 acceptance or clean-main evidence.

## Historical snapshot (do not rewrite)
- Archive snapshot base main: cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0 (Wave 5A, 2026-12-20).
- Historical source heads recorded in manifest: PR #414 0028c38d52dae7a6b8b07e7df403fbc73a83a519; PR #409 8d4d3244bbbbd768f2e17ec5cea2f4b983f06029.
- Original evidence snapshot commit: 2b97fdd76115cdcef1b13de45a00cca31d850907. Historical raw files are not modified by this revision.
- Archive conclusions remain historical: R-W2-01 and R-W2-02 were reproduced as unfixed; #414 only covered the public CLI approval boundary; M1 D1-D7 were unanswered. Do not present this archive as current main acceptance.

## Current repository state at this mapping (live GitHub check)
- Main: be5dca23b475ea026be4d0325799e832bdbc808e (#415 merged after the 505f191 baseline; #422 merged earlier).
- #414: 3ce3d51db7bd05f2af90a9da0b81e4c498b24943, base 505f191, CI green; service-layer bypass remains open and production Service Guard/Claim/Fencing/Apply is blocked on M1 D1-D7.
- #419: 65c68cda76fa (residual register v2; residual R008/R009/R010 track clean-main audit, real API capture and M1 acceptance).
- #423: 4402314a3cdf, test+modules green; 0 formal review; no M1 acceptance.
- #454: 38ba86be3f28, CI green; real main API capture BLOCKED by main-push workflow/artifacts and workflow-scope ownership; api_capture_verified is not trusted_capture_attested.
- #455: c6d13b56, status:deferred/behind; reference model only; D1-D7 WAIT_M1_DECISION.
- #417: this archive validation/mapping revision; do not use the prior total 112/113 counts as current after this revision.
- #342/#445-#453/#438/#418 status is maintained in #287; no formal review/approval/merge is claimed by this document.

## Mapping to #419 residual tracking
- R008 clean-main four-surface audit: NOT_RUN/BLOCKED; historical Wave 5A main cd8c2cd evidence is not the required current-main run.
- R009 real API capture: BLOCKED; no main-push evidence run with unique test+modules success and artifacts yet.
- R010 M1 G1-G5 acceptance: PENDING; M2 mappings do not replace M1 review/acceptance.
- R001-R007 map to the four-surface/outcome/bundle/capability/Oracle/legacy/UI residual rows in the register; see docs/acceptance/p0-8-residual-register.json.

## Verification and integrity
- Raw files, manifest.files entries for existing raw files, and historical hashes remain unchanged; this revision updates the index/docs and adds this file.
- Manifest coverage after this revision: 113 content files listed in manifest.files; SHA256SUMS covers 113 content files plus manifest.json (114 entries), excluding SHA256SUMS itself.
- Validate with the manifest/SHA256SUMS rules in README.md and REPRODUCE.md; do not treat this mapping as independent re-execution of Wave 5A.
