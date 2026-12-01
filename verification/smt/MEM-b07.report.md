CEP-SMT VERIFICATION REPORT

Target: civ-heap proof_alloc_free_inverse_and_uniqueness (registry entry MEM-b07)
Property: P-HEAP-INVERSE: bounded alloc/free sequences: every tracked live handle names a distinct live slot, the live counter equals the tracked live set after every step, every tracked free succeeds, the drain frees every surviving handle, and free(alloc()) succeeds
Profile: OWNERSHIP + ACCOUNTING

Solver: Kani bounded model checking (recorded run)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central run 2026-12-01, kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): 0 of 589 failed; log verification/evidence/kani/ (central-run-results.tsv)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: beyond the declared bounds

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a

Assumptions: 4-slot, 16-byte slab; at most 4 nondeterministic operations chosen by a symbolic u8; live-set oracle is a fixed 4-cell tracker array; security modes off (mode paths covered by MEM-b10)
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-heap --harness proof_alloc_free_inverse_and_uniqueness
