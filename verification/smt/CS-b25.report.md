CEP-SMT VERIFICATION REPORT

Target: civ-sync::semaphore_bounds (harness proof_semaphore_bounds)
Property: P-SYNC-SEM-BOUNDS: after every operation, 0 <= count <= SEM_MAX, a queued waiter implies count == 0, every operation is exactly its declared transition or a transactional typed refusal, and no arithmetic panics
Profile: BOUNDS + ACCOUNTING

Solver: Kani bounded model checking (recorded run)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central run 2026-12-01, kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): 0 of 386 failed; log verification/evidence/kani/ (central-run-results.tsv)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: Sequences longer than five and wait backings beyond four slots are outside the model; the ceiling and handoff boundaries are additionally covered by unit test test_semaphore_bounds_and_waiter_handoff

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a (no violating path within the completed bounds)

Assumptions: 4-slot wait backing; 5 symbolic operations; symbolic initial count in [0, SEM_MAX]; symbolic u64 waiter ids over the full range
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only
Reproduction Command: cargo kani -p civ-sync --harness proof_semaphore_bounds
