CEP-SMT VERIFICATION REPORT

Target: civ-intr IrqLine storm verdict (harness proof_storm_verdict_total)
Property: P-INTR-STORM-TOTAL: the storm verdict is total (no panic for any window state) and equals window_events >= STORM_THRESHOLD exactly, before and after every bounded advance/record sequence (design.md 3.6 interrupt storm detection)
Profile: CONTROL_FLOW

Solver: Kani 0.68.0 bounded model checking (recorded run 2026-12-01)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded cargo kani run, 2026-12-01 environment: 2 vCPU, 4 GiB): UNSAT-class within the declared bounds; no counterexample within the model (89 checks, 0 failed)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: the timer cadence that advances the window (the port's scope, ticket CEP-110) and the mitigation policy applied to a storm verdict (the caller's decision)

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a (no violating path within the completed bounds)

Assumptions: symbolic u64 seeded window counter through the declared cfg(kani) state witness (line.rs proof_seed_window); three symbolic advance-or-record steps with a saturating shadow specification
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-intr --harness proof_storm_verdict_total
