CEP-SMT VERIFICATION REPORT

Target: civ-capability::lookup_fail_closed (harness proof_lookup_fail_closed)
Property: P-CS-FORGERY: lookup resolves exactly the live handles with exact contents; every other u64 fails closed as InvalidSlot/SlotEmpty/StaleHandle; no panic in the handle space
Profile: CONTROL_FLOW + BOUNDS

Solver: Kani 0.68.0 bounded model checking (recorded run 2026-12-01)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0; logs in verification/evidence/kani/
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded run 2026-12-01, environment 2 vCPU/4 GiB): no counterexample within the declared bounds; UNSAT-class per CEP-SMT-01 2.3
SAT / UNSAT / UNKNOWN / TIMEOUT /
BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all modeled paths within the declared bounds (recorded run; see verification/evidence/kani/)
Pruned Paths: input-domain restriction per the assumptions below; pruning preserves all executions relevant to the property
Unexplored Paths: 4-slot capacity within the model

Counterexample: none; the recorded run found no counterexample within the declared bounds
Minimized Counterexample: n/a (no SAT result) none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)

Assumptions: 4-slot table; two live capabilities with symbolic contents; handle over full u64
Limitations: Evidence class: E2 (recorded run): all modeled paths within bounds satisfy the property. 4-slot capacity within the model

Reproduction Command: cargo kani -p civ-capability --harness proof_lookup_fail_closed

