CEP-SMT VERIFICATION REPORT

Target: civ-pmm::bitmap_run_search_consistent (harness proof_bitmap_run_search_consistent)
Property: P-MM-RUNSEARCH: find_zero_run returns Some(p) iff the run at p is verified free and minimal, None iff no origin hosts the run, Err only on structural violations
Profile: BOUNDS

Solver: Kani 0.68.0 bounded model checking (recorded run 2026-12-01)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0; logs in verification/evidence/kani/
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: RUN RESOURCE-LIMITED (recorded run 2026-12-01, environment 2 vCPU/4 GiB): exploration exceeded the per-harness budget (cut off mid-exploration); per CEP-SMT-01 2.3 this is a failure of the run and is NOT reported as success; the property remains unestablished pending a larger runner
SAT / UNSAT / UNKNOWN / TIMEOUT /
BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: recorded at proof time by cargo kani
Pruned Paths: input-domain restriction per the assumptions below; pruning preserves all executions relevant to the property
Unexplored Paths: Multi-word windows covered by allocator unit tests

Counterexample: none reached (the recorded run did not complete; no conclusion is drawn)
Minimized Counterexample: n/a (run did not complete) none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)

Assumptions: Single-word bitmap (64 bits); run in 1..=64; window within the word
Limitations: Evidence class: E0 (recorded run incomplete in this environment): property not established by the recorded run. Multi-word windows covered by allocator unit tests

Reproduction Command: cargo kani -p civ-pmm --harness proof_bitmap_run_search_consistent

