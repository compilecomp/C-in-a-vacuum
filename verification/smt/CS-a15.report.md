CEP-SMT VERIFICATION REPORT

Target: civ-capability::operations_are_transactional (harness proof_operations_are_transactional)
Property: P-CS-TRANSACTIONALITY: for every fallible operation R = Err implies S1 == S0 over all slot entries (rights, object, generation, parent, free-list link, occupancy), the accounting counter, and the free-list head (CEP-SMT-01 transactionality profile)
Profile: TRANSACTIONALITY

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
Unexplored Paths: Operation sequence bounded at 3 within the model

Counterexample: none; the recorded run found no counterexample within the declared bounds
Minimized Counterexample: n/a (no SAT result)

Assumptions: 4-slot table; one live capability; three symbolic operations over the four-operation space (alloc, derive, revoke, revoke_subtree)
Limitations: Evidence class: E2 (recorded run): all modeled paths within bounds satisfy the property. Bounded model per the assumptions; capacities and operation counts bounded as declared

Reproduction Command: cargo kani -p civ-capability --harness proof_operations_are_transactional

