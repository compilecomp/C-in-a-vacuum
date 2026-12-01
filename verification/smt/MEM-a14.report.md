CEP-SMT VERIFICATION REPORT

Target: civ-pmm::invariant_popcount_matches_allocated (harness proof_invariant_popcount_matches_allocated)
Property: P-MM-ACCOUNT: allocated_count == bitmap popcount and allocated + free == frame_count after every operation in a nondeterministic sequence
Profile: ACCOUNTING

Solver: Kani 0.68.0 bounded model checking (recorded run 2026-12-01)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded cargo kani run, 2026-12-01 environment: 2 vCPU, 4 GiB): UNSAT-class within the declared bounds; no counterexample within the model
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: Sequence length bounded at 4 within the model

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a (no violating path within the completed bounds)

Assumptions: 64-frame window; 4 nondeterministic operations
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-pmm --harness proof_invariant_popcount_matches_allocated

