# Evolve corpus run evidence (task-36)

This directory holds the positive re-run of the autonomous mechanism-space
corpus loop after the task-31 refrozen corpus was staged and evolve-p1's
generic-derived in-place adapter landed.

The earlier run's real negative result (0/10 verified, all three attempted
mechanisms rejected by the gate) is preserved separately and unchanged at:

    docs/plan/evidence/evolve-corpus-run-2026-12-13-negative/

Both runs are real: host never executes an ELF, all original/candidate
observations come from the Lima guest and the case oracle, zero provider
calls. The mechanism vocabulary is a fixed system prior; the loop autonomously
proposes/applies operators and the gate is the only acceptance authority.

Final result of this positive run: 8/10 end-to-end verified; gate accepted
literalize-inplace-window (round 1) and literalize-inplace-call-rewrite
(round 2); ledger final revision 6. The two vfprintf cases stay honestly
rejected under #206 proof discipline (13-byte window cannot carry the provable
15-byte fprintf convention; va_list data flow is not decodable-provable).
