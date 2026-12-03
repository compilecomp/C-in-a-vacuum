CEP-SMT VERIFICATION REPORT

Target: civ-capability proof_child_index_integrity (registry entry CS-b52)
Property: P-CS-CHILD-INDEX-INTEGRITY: child-index chain consistency after any bounded capability operation — every recorded link resolves to an in-bounds slot; every allocated slot with a live parent is a member of that parent's child chain with symmetric prev/next links; every child chain holds only allocated slots whose recorded parent is exactly the chain owner with the live generation; no chain repeats a slot
Profile: BOUNDS + CONTROL_FLOW

Solver: Kani bounded model checking (recorded run 2026-12-03, VERIFIED)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (log in verification/evidence/kani/civ-capability-proof_child_index_integrity.log)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (UNSAT-class: 1001 properties, 0 failed, 39 unreachable, 149 s on the 2 vCPU/4 GiB recording environment)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all modeled paths of one symbolic operation over the four-operation space with symbolic handles, rights, and objects
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: operation sequences longer than one and tables larger than three slots

Counterexample: none recorded (UNSAT within the declared bounds)
Minimized Counterexample: n/a (UNSAT result recorded)

Assumptions: 3-slot table; u32 generations; one symbolic operation from {alloc, derive, revoke, revoke_subtree}; unwind 10
Limitations: bounded model per the assumptions; evidence class E2 (verified within the recorded bound); longer operation sequences and larger tables are the declared resource-limited family

Reproduction Command: cargo kani -p civ-capability --harness proof_child_index_integrity
