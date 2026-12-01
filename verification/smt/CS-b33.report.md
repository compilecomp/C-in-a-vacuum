CEP-SMT VERIFICATION REPORT

Target: civ-intr IrqLine nesting discipline (harness proof_nesting_bound)
Property: P-INTR-NESTING-BOUND: nesting_depth never exceeds NESTING_BOUND; enter is refused with NestingOverflow exactly at the bound and leave with IllegalTransition exactly at the floor; every refusal leaves the depth unchanged (design.md 3.6 interrupt nesting)
Profile: CONTROL_FLOW + BOUNDS

Solver: Kani 0.68.0 bounded model checking (recorded run 2026-12-01)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded cargo kani run, 2026-12-01 environment: 2 vCPU, 4 GiB): UNSAT-class within the declared bounds; no counterexample within the model (120 checks, 0 failed)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: interleavings beyond the two three-step symbolic suffixes; covered by the guarded (refusal-classified) increments and decrements, which cannot move the depth on any refusal path

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a (no violating path within the completed bounds)

Assumptions: deterministic drives to NESTING_BOUND (32 enters) and to the floor (32 leaves), each followed by a three-step symbolic enter/leave sequence; a shadow u16 depth tracks the line exactly
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-intr --harness proof_nesting_bound
