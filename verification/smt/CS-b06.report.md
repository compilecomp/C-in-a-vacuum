CEP-SMT VERIFICATION REPORT

Target: civ-capability::free_list_integrity (harness proof_free_list_covers_free_slots)
Property: P-CS-FREELIST: the intrusive free list covers exactly the unallocated slots once each, contains no allocated slot, and its length equals capacity minus the allocated counter (ticket CEP-13)
Profile: OWNERSHIP + ACCOUNTING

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
Unexplored Paths: operation sequences longer than four and tables beyond four slots; covered by the LIFO/exhaustion unit matrix

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a until a SAT result exists

Assumptions: 4-slot table; four nondeterministically chosen operations (alloc, revoke, chain walk)
Limitations: Evidence class: E2 (expected): all modeled paths within bounds satisfy the property. Bounded model per the assumptions; capacities and operation counts bounded as declared

Reproduction Command: cargo kani -p civ-capability --harness proof_free_list_covers_free_slots

