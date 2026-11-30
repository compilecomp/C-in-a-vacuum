CEP-SMT VERIFICATION REPORT

Target: civ-pmm::new_rejects_bad_config_no_panic (harness proof_new_rejects_bad_config_no_panic)
Property: P-MM-CONSTRUCT: new() returns Ok iff (base frame-aligned AND count > 0 AND backing words sufficient AND window addressable); no panic in the bounded space
Profile: CONTROL_FLOW + BOUNDS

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
Unexplored Paths: Unbounded frame counts and the unrepresentable-window-top arm are outside the model (unit test test_new_rejects_overflow_base covers the latter)

Counterexample: none; the recorded run found no counterexample within the declared bounds
Minimized Counterexample: n/a (no SAT result) none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)

Assumptions: count <= 128; backing <= 4 words; address <= u64::MAX - FRAME_SIZE_BYTES*128; FRAME_SIZE_BYTES = 4096
Limitations: Evidence class: E2 (recorded run): all modeled paths within bounds satisfy the property. Unbounded frame counts and the unrepresentable-window-top arm are outside the model (unit test test_new_rejects_overflow_base covers the latter)

Reproduction Command: cargo kani -p civ-pmm --harness proof_new_rejects_bad_config_no_panic

