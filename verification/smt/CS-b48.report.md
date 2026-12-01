CEP-SMT VERIFICATION REPORT

Target: civ-klog::log::KernelLog (harness proof_ring_sequence_fifo_and_bound)
Property: P-KLOG-RING: every successful log's sequence is strictly greater than the previous successful one's; the live length never exceeds capacity and equals the shadow FIFO's live length after every step; the drain order is exactly the log order; RingFull occurs only at capacity and only under FailClosed; the payload passes through verbatim; no panic
Profile: OWNERSHIP + ACCOUNTING

Solver: Kani 0.68.0 bounded model checking (recorded run 2026-12-01)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded cargo kani run 2026-12-01, kani-verifier 0.68.0 / CBMC 6.11.0: all checks SUCCESS within the declared bounds, 0 failed, no counterexample; log in verification/evidence/kani/proof_ring_sequence_fifo_and_bound.log); verification time 6.6 s
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: the u64 sequence-ceiling arm (unreachable within 4 operations from sequence 0; covered by unit test CS-c105 through the restoration constructor)

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a (no violating path within the completed bounds)

Assumptions: 3-slot ring over 4 nondeterministic log-or-pop operations; symbolic overflow policy (EvictOldest and FailClosed both modeled); one symbolic timestamp token reused across logs; sequences start at FIRST_SEQUENCE
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-klog --harness proof_ring_sequence_fifo_and_bound
