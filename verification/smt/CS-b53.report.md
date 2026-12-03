CEP-SMT VERIFICATION REPORT

Target: civ-capability proof_cascade_collects_exactly_subtree (registry entry CS-b53)
Property: P-CS-CASCADE-EXACT-SET: the child-index cascade revokes exactly the parent-link-defined subtree — the revoked count equals the independent REFERENCE_SUBTREE_SIZES enumeration per arm, the accounting counter and popcount drop by exactly that size, and the unresolvable-root arm leaves state bit-for-bit unchanged
Profile: BOUNDS + CONTROL_FLOW

Solver: Kani bounded model checking (recorded run 2026-12-03, VERIFIED)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (log in verification/evidence/kani/civ-capability-proof_cascade_collects_exactly_subtree.log)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (UNSAT-class within the declared bounds, 2 s on the 2 vCPU/4 GiB recording environment)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all modeled paths of the symbolic three-way selector over the concrete-handle cascade arms (root cascade, child cascade, unresolvable stale root)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: fully symbolic handle values and forests larger than two slots (the symbolic-index array surgery exceeds the recording environment's memory; recorded as the resource-limited family, never as a pass)

Counterexample: none recorded (UNSAT within the declared bounds)
Minimized Counterexample: n/a (UNSAT result recorded)

Assumptions: deterministic 2-slot derivation forest (root, child); concrete handles per selector arm; u32 generations; unwind 10
Limitations: bounded model per the assumptions; evidence class E2 (verified within the recorded bound); the exact-set obligation at larger forests is discharged by the 28-scenario adversarial matrix CS-c112 and remains the declared Kani resource gap

Reproduction Command: cargo kani -p civ-capability --harness proof_cascade_collects_exactly_subtree
