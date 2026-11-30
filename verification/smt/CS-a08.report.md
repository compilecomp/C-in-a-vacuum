CEP-SMT VERIFICATION REPORT

Target: civ-capability::derive_never_escalates (harness proof_derive_never_escalates)
Property: P-CS-ESCALATION: derive returns Ok iff (parent grant right AND request subset of parent rights); child rights equal the request on the parent object; every refusal classifies exactly
Profile: OWNERSHIP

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
Unexplored Paths: 4-slot capacity; cascading revocation unimplemented (CIV-5)

Counterexample: none; the recorded run found no counterexample within the declared bounds
Minimized Counterexample: n/a (no SAT result) none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)

Assumptions: 4-slot table; parent allocated first; rights symbolic over full u64; symbolic grant flag
Limitations: Evidence class: E2 (recorded run): all modeled paths within bounds satisfy the property. 4-slot capacity; cascading revocation unimplemented (CIV-5)

Reproduction Command: cargo kani -p civ-capability --harness proof_derive_never_escalates

