CEP-SMT VERIFICATION REPORT

Target: civ-heap proof_handle_fail_closed (registry entry MEM-b09)
Property: P-HEAP-FAILCLOSED: any u64 handle presented to free and slot_mut either matches the live handle (Ok) or fails closed with InvalidSlot/SlotNotLive/StaleHandle and bit-for-bit unchanged control state; the accepted free is followed by a refused double free classified SlotNotLive
Profile: OWNERSHIP + LIFETIME

Solver: Kani bounded model checking (recorded run)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central run 2026-12-01, kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): 0 of 651 failed; log verification/evidence/kani/ (central-run-results.tsv)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: beyond the declared bounds

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a

Assumptions: 4-slot, 16-byte slab with one live allocation; symbolic raw handle over the full u64 space; control state compared through an owned snapshot tuple (counter, free head, metadata array)
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-heap --harness proof_handle_fail_closed
