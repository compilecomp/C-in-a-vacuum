CEP-SMT VERIFICATION REPORT

Target: civ-pmm::find_zero_cyclic (harness proof_cyclic_scan_matches_two_segment)
Property: P-MM-CYCLIC-EQ: the cyclic first-free scan returns exactly the two-segment composition find_zero(from, limit) or-else find_zero(0, from) over the bounded model (ticket CEP-11 repair equivalence)
Profile: CONTROL_FLOW + ACCOUNTING

Solver: Kani bounded model checking (UNVERIFIED: awaiting recorded run)
Solver Version: recorded at proof time in verification/evidence/toolchain.json
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: UNVERIFIED (expected classification on a recorded run: UNSAT per CEP-SMT-01 2.3; UNKNOWN/TIMEOUT/BOUND_EXCEEDED will be reported as failure, never as success)
SAT / UNSAT / UNKNOWN / TIMEOUT /
BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: recorded at proof time by cargo kani
Pruned Paths: input-domain restriction per the assumptions below; pruning preserves all executions relevant to the property
Unexplored Paths: multi-word bitmaps (cyclic) beyond the two-word bound and multi-word windows (fused) beyond the single-word bound; covered by the adversarial unit matrices

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a until a SAT result exists

Assumptions: two bitmap words (128 bits); symbolic word contents; from < limit <= 128
Limitations: Evidence class: E2 (expected): all modeled paths within bounds satisfy the property. Bounded model per the assumptions; word counts bounded as declared

Reproduction Command: cargo kani -p civ-pmm --harness proof_cyclic_scan_matches_two_segment

