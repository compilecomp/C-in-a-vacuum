CEP-SMT VERIFICATION REPORT

Target: civ-proc::transition (harness proof_process_state_machine_total)
Property: P-PROC-LIFECYCLE: transitions succeed exactly when the legal-transition predicate allows, every non-live identifier fails closed with a typed classification, and no input panics (design.md 3.2 lifecycle totality)
Profile: CONTROL_FLOW

Solver: Kani bounded model checking (UNVERIFIED: awaiting recorded run)
Solver Version: recorded at proof time in verification/evidence/toolchain.json
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: UNVERIFIED (expected classification on a recorded run: UNSAT per CEP-SMT-01 2.3; UNKNOWN/TIMEOUT/BOUND_EXCEEDED will be reported as failure, never as success)
SAT / UNSAT / UNKNOWN / TIMEOUT /
BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: recorded at proof time by cargo kani
Pruned Paths: input-domain restriction per the assumptions below; pruning preserves all executions relevant to the property
Unexplored Paths: multi-process interleavings and transition sequences longer than one; covered by the lifecycle walk unit matrix (CS-c23)

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a until a SAT result exists

Assumptions: 4-slot table; one created process (symbolic credentials, symbolic nonzero salt); symbolic target state over all five lifecycle states; symbolic full-u64 identifier
Limitations: Evidence class: E2 (expected): all modeled paths within bounds satisfy the property. Bounded model per the assumptions; capacities and salt entropy bounded as declared

Reproduction Command: cargo kani -p civ-proc --harness proof_process_state_machine_total

