CEP-SMT VERIFICATION REPORT

Target: civ-time proof_monotonic_comparison_totality (registry entry CS-b42)
Property: P-TIME-MONO-TOTAL: before/after classification is total and panic-free: identical stamps never before each other; distinct stamps classified in exactly one direction; the antipodal pair is unclassified exactly as documented; MAX-to-zero wraps as specified
Profile: CONTROL_FLOW + ARITHMETIC

Solver: Kani bounded model checking (recorded run)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded run 2026-12-01, kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): 0 of 94 failed (1 unreachable)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: beyond the declared bounds

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a

Assumptions: all u64 pairs (exhaustive via symbolic values); documented antipodal-pair gap at exactly 2^63 distance
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-time --harness proof_monotonic_comparison_totality
