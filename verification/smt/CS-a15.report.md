CEP-SMT VERIFICATION REPORT

Target: civ-capability proof_operations_are_transactional (registry entry CS-a15)
Property: P-CS-TRANSACTIONALITY: for every fallible operation R = Err implies S1 == S0 over all slot entries (rights, object, generation, parent, child-index links, free-list link, occupancy), the accounting counter, and the free-list head (CEP-SMT-01 transactionality profile)
Profile: TRANSACTIONALITY

Solver: Kani bounded model checking (re-run 2026-12-03 after the CEP-16 revision, VERIFIED)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (log in verification/evidence/kani/civ-capability-proof_operations_are_transactional.log)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (UNSAT-class within the declared bounds, 4 s on the 2 vCPU/4 GiB recording environment)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all modeled paths of one symbolic operation selection over the thirteen-arm concrete classification scaffold (alloc, derive from the grant-holding root / the grant-less root / the child / a stale handle / an out-of-range handle, revoke of the live root / stale / out-of-range / empty-slot handles, revoke_subtree of the live root / stale / out-of-range handles) with symbolic rights and objects
Pruned Paths: arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: multi-step operation selections and fully symbolic handle values (the symbolic-index array surgery exceeds the recording environment's memory; recorded as the resource-limited variant, never as a pass; sequence coverage is carried by CS-b52, CS-b06, and the CS-c112..c115 host matrices)

Counterexample: none recorded (UNSAT within the declared bounds)
Minimized Counterexample: n/a (UNSAT result recorded)

Assumptions: 4-slot table; concrete classification scaffold (grant-holding root with a derived child, grant-less root, empty slot, stale handle, out-of-range handle); one symbolic operation selection per run; unwind 12
Limitations: bounded model per the assumptions; evidence class E2 (verified within the recorded bound); the pre-revision three-symbolic-operation bound of the 2026-12-01 run referred to the pre-CEP-16 implementation and the fully symbolic-handle form is the declared resource-limited variant

Reproduction Command: cargo kani -p civ-capability --harness proof_operations_are_transactional
