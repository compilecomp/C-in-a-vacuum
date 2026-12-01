CEP-SMT VERIFICATION REPORT

Target: civ-pmm::new_rejects_bad_config_no_panic (harness proof_new_rejects_bad_config_no_panic)
Property: P-MM-CONSTRUCT: new() returns Ok iff (base frame-aligned AND count > 0 AND backing words sufficient AND window addressable); no panic in the bounded space
Profile: CONTROL_FLOW + BOUNDS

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
Unexplored Paths: Unbounded frame counts and the unrepresentable-window-top arm are outside the model (unit test test_new_rejects_overflow_base covers the latter)

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a (no violating path within the completed bounds)

Assumptions: count <= 128; backing <= 4 words; address <= u64::MAX - FRAME_SIZE_BYTES*128; FRAME_SIZE_BYTES = 4096
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-pmm --harness proof_new_rejects_bad_config_no_panic

