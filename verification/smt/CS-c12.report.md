CEP-SMT VERIFICATION REPORT

Target: civ-proc::transition (harness proof_process_state_machine_total)
Property: P-PROC-LIFECYCLE: transitions succeed exactly when the legal-transition predicate allows, every non-live identifier fails closed with a typed classification, and no input panics (design.md 3.2 lifecycle totality)
Profile: CONTROL_FLOW

Solver: Kani 0.68.0 bounded model checking (recorded run 2026-12-01)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded cargo kani run, 2026-12-01 environment: 2 vCPU, 4 GiB): UNSAT-class within the declared bounds; no counterexample within the model
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: multi-process interleavings and transition sequences longer than one; covered by the lifecycle walk unit matrix (CS-c23)

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a (no violating path within the completed bounds)

Assumptions: 4-slot table; one created process (symbolic credentials, symbolic nonzero salt); symbolic target state over all five lifecycle states; symbolic full-u64 identifier
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-proc --harness proof_process_state_machine_total

