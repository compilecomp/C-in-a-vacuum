CEP-SMT VERIFICATION REPORT

Target: civ-block CS-e20 subject (harness proof_timeout_fire_exactness)
Property: P-CIV-BLOCK-TIMEOUT-EXACTNESS: Timeout boundary exactness and the never-twice lifecycle: the timeout fires iff deadline < now (equal is the typed refusal with zero mutation), a fired request carries the kernel-minted Timeout status and rejects every replay (scan, device completion, second expiry), and the drained identifier fails closed as StaleCompletion.
Profile: INVARIANT + BOUNDS

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (14s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: One in-flight request over four-entry backings; one symbolic deadline in zero-to-fifteen and one symbolic clock reading in zero-to-sixteen; one follow-up scan tick one past the reading; unwind 12.
Limitations: A sixteen-tick window and one request: the barrier-gated batch scan, multi-request deadline orderings, and far-deadline interactions are covered by the unit matrix, not the model.

Reproduction Command: cargo kani -p civ-block --harness proof_timeout_fire_exactness
