CEP-SMT VERIFICATION REPORT

Target: civ-sched proof_on_tick_total_and_exact (registry entry CS-b21)
Property: P-CS-TICK: on_tick returns Keep exactly when the level index is below PRIORITY_LEVELS and the consumed count is below QUANTUM; every other input pair returns PreemptToNext; no panic on any input (the domain is exhaustive, so this harness is total, not bounded by operation count)
Profile: CONTROL_FLOW

Solver: Kani bounded model checking (recorded run)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central run 2026-12-01, kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): 0 of 4 failed; log verification/evidence/kani/ (central-run-results.tsv)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: beyond the declared bounds

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a

Assumptions: exhaustive input domain: every u8 level (256 values) x every u16 consumed count (65536 values), covered symbolically; no loops, unwind 8 nominal
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-sched --harness proof_on_tick_total_and_exact
