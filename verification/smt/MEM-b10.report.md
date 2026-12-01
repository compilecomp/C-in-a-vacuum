CEP-SMT VERIFICATION REPORT

Target: civ-heap proof_accounting_invariant_and_write_bounds (registry entry MEM-b10)
Property: P-HEAP-INVARIANT: live_count + free_count == capacity and live_count == live_popcount after every operation; the intrusive free list covers exactly the free slots with in-domain links, no repeats, and no live slot; zero-on-alloc clears every slot byte and poison-on-free fills the slot body (bytes 8..16) with POISON_BYTE behind the eight-byte link
Profile: ACCOUNTING + BOUNDS

Solver: Kani bounded model checking (recorded run)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central run 2026-12-01, kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): 0 of 658 failed; log verification/evidence/kani/ (central-run-results.tsv)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: beyond the declared bounds

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a

Assumptions: 4-slot, 16-byte slab with zero-on-alloc and poison-on-free enabled; at most 4 nondeterministic operations; free-list integrity walked by the MEM-b10h walker helper over the byte-resident links
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-heap --harness proof_accounting_invariant_and_write_bounds
