# proof_lockdep_cycle_exactness

Function ID: CS-b63 (domain CS)

## Tier 1: Beginner

Kani harness for the lock dependency tracker (ticket CEP-98): over the bounded model (a small class count with symbolic edge graphs), record_acquire refuses exactly when a walk from the acquired class reaches a held class, the reported path's consecutive pairs are real matrix edges with the final node held, the acyclicity invariant is preserved on every path, and refused records leave the matrix and stack byte-identical.

## Tier 2: Silicon Reality

Kani bounded model over the shipped source. RUN RESOURCE-LIMITED on the recorded 2026-12-04 attempts (honest non-claim, never a pass): both the 5-step and the reduced 3-step forms were OOM-killed in the 2 vCPU class recording environment (logs preserved — the DFS unwind grid dominates the model size); the properties are host-pinned by the exact-cycle matrices CS-c131/CS-c141/CS-c142/CS-c143 and the harness stays registered for the central re-run. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the refusal and the report are the same walk.
2. Truncation: none; the path buffer is sized for the simple-path bound.
3. Wrapping: the matrix index is bounded.
4. Error codes: CycleDetected, InvalidArgument, StackFull on their exact arms.
