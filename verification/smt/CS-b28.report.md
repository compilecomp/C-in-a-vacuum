CEP-SMT VERIFICATION REPORT

Target: civ-rng proof_repetition_count_verdict_total (registry entry CS-b28)
Property: P-RNG-HEALTH-REP: the repetition-count verdict equals the independent repeat predicate on every observation: Unhealthy(RepetitionStreak) exactly when the current sample equals the previous; no panic
Profile: CONTROL_FLOW

Solver: Kani bounded model checking (recorded run)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded run 2026-12-01, kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): 0 of 125 failed (1 unreachable); log verification/evidence/kani/proof_repetition_count_verdict_total.log
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: beyond the declared bounds

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a

Assumptions: symbolic stream of 4 observations over the full u64 sample space; no kani::assume
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-rng --harness proof_repetition_count_verdict_total
