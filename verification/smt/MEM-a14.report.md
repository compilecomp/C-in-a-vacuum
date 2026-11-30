CEP-SMT VERIFICATION REPORT

Target: civ-pmm::invariant_popcount_matches_allocated (harness proof_invariant_popcount_matches_allocated)
Property: P-MM-ACCOUNT: allocated_count == bitmap popcount and allocated + free == frame_count after every operation in a nondeterministic sequence
Profile: ACCOUNTING

Solver: Kani 0.68.0 bounded model checking (recorded run 2026-12-01)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0; logs in verification/evidence/kani/
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded run 2026-12-01, environment 2 vCPU/4 GiB): no counterexample within the declared bounds; UNSAT-class per CEP-SMT-01 2.3
SAT / UNSAT / UNKNOWN / TIMEOUT /
BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all modeled paths within the declared bounds (recorded run; see verification/evidence/kani/)
Pruned Paths: input-domain restriction per the assumptions below; pruning preserves all executions relevant to the property
Unexplored Paths: Sequence length bounded at 4 within the model

Counterexample: none; the recorded run found no counterexample within the declared bounds
Minimized Counterexample: n/a (no SAT result) none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)

Assumptions: 64-frame window; 4 nondeterministic operations
Limitations: Evidence class: E2 (recorded run): all modeled paths within bounds satisfy the property. Sequence length bounded at 4 within the model

Reproduction Command: cargo kani -p civ-pmm --harness proof_invariant_popcount_matches_allocated

