CEP-SMT VERIFICATION REPORT

Target: civ-block CS-e19 subject (harness proof_flush_barrier_order)
Property: P-CIV-BLOCK-FLUSH-BARRIER: The flush barrier's exact acceptance boundary: a post-flush request never completes before the in-flight flush (typed refusal, zero mutation), and the flush completes exactly when every earlier request completed, after which the post-flush request completes.
Profile: SCHEDULING + FIFO

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (13s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: Four concrete requests (two reads, one flush, one write) over four-entry backings with symbolic completion booleans for the pre-flush reads; unwind 12.
Limitations: A four-request sequence: longer barrier chains, queued-but-unpopped earlier requests, and the timeout-scan interaction with the barrier are covered by the unit matrix, not the model.

Reproduction Command: cargo kani -p civ-block --harness proof_flush_barrier_order
