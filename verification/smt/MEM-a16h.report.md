CEP-SMT VERIFICATION REPORT

Target: civ-pmm::bitmap_set_run_bounds (harness proof_bitmap_set_run_bounds)
Property: P-MM-SETRUN: Ok(set_run) over a verified-free run raises popcount by exactly run_len and sets every run bit; structural violations are rejected without mutation
Profile: BOUNDS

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
Unexplored Paths: Multi-word behavior covered by allocator unit tests

Counterexample: none reported within the explored budget; property NOT established and NOT claimed
Minimized Counterexample: n/a (no completed search)

Assumptions: Single-word bitmap; run in 1..=64 within bounds; call guarded by run_is_zero
Limitations: bounded model per the assumptions; evidence class E2 (expected): all modeled paths within bounds satisfy the property; property NOT established by the recorded run and NOT claimed

Reproduction Command: cargo kani -p civ-pmm --harness proof_bitmap_set_run_bounds

