CEP-SMT VERIFICATION REPORT

Target: civ-rng proof_pool_drain_exactness (registry entry CS-b31)
Property: P-RNG-DRAIN-EXACT: drain_seed consumes exactly the account (SeedMaterial equals pre-drain samples and bits; counters reset to zero; next accumulate writes slot zero) or refuses NotEnoughEntropy exactly below MIN_SEED_BITS with state unchanged; no panic
Profile: BOUNDS + ACCOUNTING

Solver: Kani bounded model checking (recorded run)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded run 2026-12-01, kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): 0 of 292 failed (1 unreachable); log verification/evidence/kani/proof_pool_drain_exactness.log
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: beyond the declared bounds

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a

Assumptions: kani::assume(claim <= MAX_SAMPLE_ENTROPY_BITS) bounds both symbolic claims (out-of-range arm covered by CS-b27); 4-slot backing over 5 symbolic accumulate steps (the Ok arm requires 4 full claims, the only way to reach MIN_SEED_BITS inside the bound)
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-rng --harness proof_pool_drain_exactness
