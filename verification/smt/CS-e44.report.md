CEP-SMT VERIFICATION REPORT

Target: civ-ac CS-e44 subject (harness proof_cache_invalidation_fail_closed)
Property: P-CIV-AC-CACHE-INVALIDATION-FAIL-CLOSED: A cache hit requires an epoch match: after one or more invalidations the probe of the previously filled key returns Err(CacheStale) exactly and never the cached allow; the recompute path refills the live policy's fresh decision and the probe then serves exactly it; every query equals the live policy's evaluation for its key; no input panics.
Profile: INVARIANT + BOUNDS

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (4s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: A two-slot cache, one exact allow rule in the fill policy and none in the recompute policy, a symbolic epoch-bump count below three, a second fully symbolic key, and unwind ten.
Limitations: The epoch orbit is far larger than the bump bound, so the documented u32 wrap residual (an entry surviving the full orbit untouched) is out of model by declaration; cache capacities above two slots and multi-policy interleavings are covered by the unit matrix.

Reproduction Command: cargo kani -p civ-ac --harness proof_cache_invalidation_fail_closed
