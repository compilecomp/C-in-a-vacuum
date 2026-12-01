CEP-SMT VERIFICATION REPORT

Target: civ-klog::assert::check (harness proof_assertion_totality_and_token)
Property: P-KLOG-ASSERT: the assertion outcome's arm mirrors the condition exactly; Held carries the (message_id, arg) pair verbatim with no failure; Failed carries PanicReason::AssertionFailed with the id and argument verbatim; detail_token/from_detail_token are exact inverses on the masked domain; no panic
Profile: CONTROL_FLOW

Solver: Kani 0.68.0 bounded model checking (recorded run 2026-12-01)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded cargo kani run 2026-12-01, kani-verifier 0.68.0 / CBMC 6.11.0: all checks SUCCESS within the declared bounds, 0 failed, no counterexample; log in verification/evidence/kani/proof_assertion_totality_and_token.log); verification time 0.8 s
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: none within the input space; the real abort driven by a Failed outcome is the port's scope (ticket CEP-119) and is outside the model

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a (no violating path within the completed bounds)

Assumptions: full symbolic (bool, u16, u64) input space for (condition, message_id, arg); no loops beyond closed-set matches
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-klog --harness proof_assertion_totality_and_token
