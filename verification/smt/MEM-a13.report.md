CEP-SMT VERIFICATION REPORT

Target: civ-pmm::reserve_conflict_is_atomic (harness proof_reserve_conflict_is_atomic)
Property: P-MM-RESERVE: reserve returns RegionInUse iff the range intersects the allocation; rejection preserves state; acceptance leaves no free frame inside the range with exhaustion only after the complement drains
Profile: OWNERSHIP + TRANSACTIONALITY

Solver: Kani 0.68.0 bounded model checking (recorded run 2026-12-01)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0; logs in verification/evidence/kani/
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: RUN RESOURCE-LIMITED (recorded run 2026-12-01, environment 2 vCPU/4 GiB): CBMC out of memory in the recording environment; per CEP-SMT-01 2.3 this is a failure of the run and is NOT reported as success; the property remains unestablished pending a larger runner
SAT / UNSAT / UNKNOWN / TIMEOUT /
BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: recorded at proof time by cargo kani
Pruned Paths: input-domain restriction per the assumptions below; pruning preserves all executions relevant to the property
Unexplored Paths: Out-of-window ranges covered by test_reserve_range_out_of_window_rejected

Counterexample: none reached (the recorded run did not complete; no conclusion is drawn)
Minimized Counterexample: n/a (run did not complete) none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)

Assumptions: 64-frame window; range inside the managed window (out-of-window arm covered by unit test)
Limitations: Evidence class: E0 (recorded run incomplete in this environment): property not established by the recorded run. Out-of-window ranges covered by test_reserve_range_out_of_window_rejected

Reproduction Command: cargo kani -p civ-pmm --harness proof_reserve_conflict_is_atomic

