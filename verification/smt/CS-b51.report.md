CEP-SMT VERIFICATION REPORT

Target: civ-klog::crash::CrashRecorder (harness proof_crash_store_bounded_and_fifo)
Property: P-KLOG-CRASH: the stored length never exceeds CRASH_CAPACITY and equals the shadow FIFO's live length after every step; record returns Ok only below capacity and CrashStoreFull only at capacity with the refused counter incremented by exactly one and the store contents unchanged; the drain order is exactly the record order with reason and token verbatim; the store drains exactly to empty; no panic
Profile: OWNERSHIP + ACCOUNTING

Solver: Kani 0.68.0 bounded model checking (recorded run 2026-12-01)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded cargo kani run 2026-12-01, kani-verifier 0.68.0 / CBMC 6.11.0: all checks SUCCESS within the declared bounds, 0 failed, no counterexample; log in verification/evidence/kani/proof_crash_store_bounded_and_fifo.log); verification time 97.1 s
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: PanicReason::from_u8 totality over the full u8 range (covered by unit test CS-c110); the persistent-storage drain (ticket CEP-121) is outside the model

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a (no violating path within the completed bounds)

Assumptions: 10 nondeterministic record-or-pop operations (above CRASH_CAPACITY = 8, so the refusal arm is reachable); reasons drawn from the closed five-variant set through a symbolic selector; detail tokens over the full u64 range
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-klog --harness proof_crash_store_bounded_and_fifo
