CEP-SMT VERIFICATION REPORT

Target: civ-sync::ticket_mutual_exclusion_core (harness proof_ticket_mutual_exclusion_core)
Property: P-SYNC-TICKET-MX: after every operation of any bounded sequence, now_serving <= next_ticket, both counters are non-decreasing, acquire issues exactly the pre-increment next_ticket and release advances now_serving by exactly one (refusals transactional), at most one tracked ticket is the holder, and all issued tickets are pairwise distinct
Profile: CONTROL_FLOW + BOUNDS

Solver: Kani bounded model checking (recorded run)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central run 2026-12-01, kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): 0 of 195 failed; log verification/evidence/kani/ (central-run-results.tsv)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: Operation sequences longer than four and live counters above the 4-step reach are outside the model; the u32 ceiling itself is covered by unit test test_ticket_lock_overflow_boundary through the from_counters restoration path

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a (no violating path within the completed bounds)

Assumptions: 4-operation symbolic sequences; symbolic operation choice per step; tickets derive from the u32 counters; ceiling arm reached through the transactional-refusal assertions
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only
Reproduction Command: cargo kani -p civ-sync --harness proof_ticket_mutual_exclusion_core
