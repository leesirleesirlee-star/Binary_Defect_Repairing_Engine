# M3 Unavailability: Handoff of All M3-Dependent Items to M1 (2026-12-19)

**Status: formal M2 handoff/decision request. User reports M3 has no computer access for an extended period. No M3 review, approval, implementation or verification is fabricated; M2 does not self-approve/self-merge and does not take over M3 authority. M1 is requested to review directly, delegate, or designate an authorized alternate with the required independence.**

## 1. Situation

- M3 is unavailable for an extended period; every work item that requires M3 review/approval, M3 independent verification, or M3-owned implementation cannot be completed by M3 in that period.
- M2 cannot substitute for M3 independent verification or approval (independence/trust-boundary rule) and cannot edit CODEOWNERS/reviewers/approval policy.
- This document hands all M3-dependent items to M1 for direct decision/action or authorized reassignment. Items not reassigned remain blocked/OPEN; they must not be marked done, approved, verified, or production-ready by M2.

## 2. M3 review/approval items handed to M1

| Item | Exact head / location | What M3 was to do | M1 requested action | State if unassigned |
|---|---|---|---|---|
| #400 Replay no-provider proof + immutable snapshot | head 816b7bef; tests 11 passed; CI green | Independent review of replay no-provider runtime proof and frozen snapshot binding; check public replay entry coverage | M1 review directly, or designate alternate independent reviewer; record decision | P0-09-4 remains IN PROGRESS; no merge |
| #367 Candidate CAS integrity | head c8ca56e7; CI green | M1/M3 review of Jobs Candidate CAS inspection | M1 review directly or assign; exact-head approval required | OPEN; no merge |
| #368 GUI Verified-before-CAS recheck | head 9375262b; CI green | M1/M3 review; GUI test migration ownership decision (Option A) | M1 decides GUI test ownership and reviews | OPEN; no merge; #355 P0-blocking |
| #369 read-only OutcomeV2/EvidenceBundle CLI | head 42d6273f; CI green | M1/M3 review | M1 review directly or assign | OPEN; no merge |
| #395 / #396 decision/status docs | #395 head 4212200a; #396 head ce7beabc | M1/M3 review of decision records, findings, Plan 44 | M1 review; M1 already accepted Plan 44 as supplement subject to corrections | Review pending |
| R1 Option A+C prototype #397 | Draft head b5b259b8; 24 tests | M3 verifier quarantine requirements; review of architecture/prototype boundary | M1 confirms M3 responsibilities reassigned/delegated or held | R1 remains OPEN; no production real-time revocation claim |

## 3. M3-owned implementation / independent verification items handed to M1

1. **P0-09-2 Production Verifier signing and trust root (D1 implementation)** — M3 owns verifier signing logic, key custody/lifecycle, canonical payload and signature verification; M1 owns trust policy/signer/trust-root approval. M3 unavailable: these implementation/independent verification tasks cannot proceed. M1 requested to: (a) designate an authorized implementer/reviewer or reassign to another owner under M1 governance; (b) confirm whether production signing remains blocked until M3/alternate is available; (c) keep pinned trust root, key rotation/revocation/expiry and negative tests as closure conditions. M2 cannot self-approve or claim signing implemented; Production Verified/Release remain blocked.
2. **P0-09-3 independent verifier-side evidence requirements and unified-main four-surface audit** — M3 independent verification/evidence role. M1 requested to designate alternate independent verifier/reviewer or explicitly hold #355 until available. #355 remains P0-blocking; #382 final merged-head audit still required after #367-#369 merge.
3. **P0-09-4 Replay no-provider independent check** — M3 was to independently check the no-provider invariant; M1 requested to review #400 directly or designate alternate; M2 runtime snapshot/no-provider evidence is ready (head 816b7bef).
4. **R1-T17 true downstream Verifier Final Claim/Release race proof** — requires M3 verifier/claim/release interface and independent verification. M1 requested to specify an alternate owner/interface or mark blocked until M3/alternate; M2 prototype quarantine gate and recovery semantics are not a substitute for real downstream wiring. R1 remains OPEN.
5. **D1 production trust-root / signer identity governance** — M1 owns policy/signer/trust-root approval; M3 owns implementation. M1 requested to confirm whether M1 alone can maintain policy while implementation waits, and what production claims remain prohibited (all: Production Verified, production SUPPORTED, Release).
6. **M3 independent checks for #355/#367-#369 and Gate A-E evidence** — M1 requested to assign independent reviewer(s) for M3-scope evidence or hold gates; all Gates remain OPEN and Release NOT_REQUESTED.

## 4. M2 work that can continue without M3 (no M3 authority assumed)

- Option A GUI test migration scratch validation and Jobs-only PR preparation (subject to M1 ownership decision).
- R1 prototype hardening within M1-approved A+C boundary: Task Writer Inventory, recovery semantics, dirfd/lock hardening, prototype tests; still Draft, not integrated.
- #367-#369 exact-head CI maintenance only as needed; no unnecessary code changes while awaiting review.
- #382 final audit script/evidence preparation (not execution/final audit until #367-#369 merged on unified main).
- P0-09 Findings Matrix / Plan 44 maintenance and evidence packaging.
- P1/P2 research-only PoCs within existing boundaries; no SUPPORTED/product claims.

## 5. Boundary / prohibited claims

- No M3 review/approval/independent verification is fabricated or assumed.
- M2 does not self-approve/self-merge, does not modify CI/allowlist/CODEOWNERS/reviewers/approval policy, and does not claim production Verified/Release, R1 resolved, P0 closed, Guest Sandbox CONFIRMED, or production SUPPORTED.
- #384 0d07c8ac rejected; #392 CLOSED; D1-D4 countersigned; R1 A+C approved; all PR approvals remain 0 unless M1/M3/alternate records them.

## 6. Requested M1 response

1. Acknowledge M3 unavailability and specify which M3 review/approval items M1 will perform directly, and which require an alternate independent reviewer (name/role/authority).
2. Decide whether Option A GUI test migration is carried by #368 and approve the scratch plan.
3. Decide disposition of #400, #367, #368, #369 reviews/merges under M3 unavailability.
4. Decide whether P0-09-2 and R1-T17 downstream verification are held until M3/alternate or reassigned; state what remains blocked.
5. Confirm no production Verified/Release or R1 closure occurs without the required independent evidence/approval.
