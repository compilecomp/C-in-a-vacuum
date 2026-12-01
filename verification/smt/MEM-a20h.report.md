CEP-SMT VERIFICATION REPORT

Target: civ-pmm::find_zero_cyclic (harness proof_cyclic_scan_matches_two_segment)
Property: P-MM-CYCLIC-EQ: the cyclic first-free scan returns exactly the two-segment composition find_zero(from, limit) or-else find_zero(0, from) over the bounded model (ticket CEP-11 repair equivalence)
Profile: CONTROL_FLOW + ACCOUNTING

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
Unexplored Paths: multi-word bitmaps (cyclic) beyond the two-word bound and multi-word windows (fused) beyond the single-word bound; covered by the adversarial unit matrices

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a (no violating path within the completed bounds)

Assumptions: two bitmap words (128 bits); symbolic word contents; from < limit <= 128
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-pmm --harness proof_cyclic_scan_matches_two_segment

