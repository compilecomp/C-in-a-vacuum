CEP-SMT VERIFICATION REPORT

Target: civ-pmm::reserve_conflict_is_atomic (harness proof_reserve_conflict_is_atomic)
Property: P-MM-RESERVE: reserve returns RegionInUse iff the range intersects the allocation; rejection preserves state; acceptance leaves no free frame inside the range with exhaustion only after the complement drains
Profile: OWNERSHIP + TRANSACTIONALITY

Solver: Kani 0.68.0 bounded model checking (recorded run 2026-12-01)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: RUN RESOURCE-LIMITED (recorded cargo kani run, 2026-12-01, environment 2 vCPU/4 GiB): CBMC out of memory in the recording environment; property NOT established by the recorded run and NOT claimed; rerun on a larger runner to discharge
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: partial (solver aborted or timed out before completing the bounded search; see the per-harness log)
Pruned Paths: n/a (no completed search; environment-limited run)
Unexplored Paths: Out-of-window ranges covered by test_reserve_range_out_of_window_rejected

Counterexample: none reported within the explored budget; property NOT established and NOT claimed
Minimized Counterexample: n/a (no completed search)

Assumptions: 64-frame window; range inside the managed window (out-of-window arm covered by unit test)
Limitations: bounded model per the assumptions; evidence class E2 (expected): all modeled paths within bounds satisfy the property; property NOT established by the recorded run and NOT claimed

Reproduction Command: cargo kani -p civ-pmm --harness proof_reserve_conflict_is_atomic

