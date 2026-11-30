CEP-SMT VERIFICATION REPORT

Target: civ-pmm::find_zero_cyclic (harness proof_cyclic_scan_matches_two_segment)
Property: P-MM-CYCLIC-EQ: the cyclic first-free scan returns exactly the two-segment composition find_zero(from, limit) or-else find_zero(0, from) over the bounded model (ticket CEP-11 repair equivalence)
Profile: CONTROL_FLOW + ACCOUNTING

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
Unexplored Paths: multi-word bitmaps (cyclic) beyond the two-word bound and multi-word windows (fused) beyond the single-word bound; covered by the adversarial unit matrices

Counterexample: none; the recorded run found no counterexample within the declared bounds
Minimized Counterexample: n/a (no SAT result)

Assumptions: two bitmap words (128 bits); symbolic word contents; from < limit <= 128
Limitations: Evidence class: E2 (recorded run): all modeled paths within bounds satisfy the property. Bounded model per the assumptions; word counts bounded as declared

Reproduction Command: cargo kani -p civ-pmm --harness proof_cyclic_scan_matches_two_segment

