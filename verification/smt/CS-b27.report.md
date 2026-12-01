CEP-SMT VERIFICATION REPORT

Target: civ-rng proof_entropy_accounting_total (registry entry CS-b27)
Property: P-RNG-ACCOUNT: accumulate is total and exact: Ok advances samples by one and bits by the claim; InvalidEntropyClaim covers exactly claims above the sample width; EntropyCapExceeded exactly the over-cap projections; PoolFull exactly the saturated ring; refusals change nothing; bits never exceed the cap
Profile: BOUNDS + ARITHMETIC

Solver: Kani bounded model checking (recorded run)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded run 2026-12-01, kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): 0 of 259 failed; log verification/evidence/kani/proof_entropy_accounting_total.log
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: beyond the declared bounds

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a

Assumptions: full u8 claim range over 65 symbolic accumulate steps into a 64-slot pool (64 full claims reach the cap exactly, so the cap and capacity refusal arms are both reachable at the 65th step); ENTROPY_CAP_BITS = 4096; no kani::assume
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-rng --harness proof_entropy_accounting_total
