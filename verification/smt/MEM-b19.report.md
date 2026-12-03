CEP-SMT VERIFICATION REPORT

Target: civ-vmm proof_split_coalesce_roundtrip_neutral (registry entry MEM-b19)
Property: P-VMM-ROUNDTRIP-2M: the 2 MiB split-then-coalesce round trip is an identity on the covering translation (the coalesce returns the exact original (pa, flags), the query equals the pre-split answer, the accounting returns to the post-map value with allocated plus free equal to the total), and the two events arrive in FIFO order as one Split then one Coalesce naming the same base
Profile: OWNERSHIP + ACCOUNTING

Solver: Kani bounded model checking (central run pending)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: UNVERIFIED (registered; pending the central run)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all modeled paths pending the run
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: four-table arena; symbolic canonical 2 MiB-aligned va, in-window above-pool 2 MiB-aligned pa, validated flags; unwind 2100 covers the 512-entry fill and scan loops of both engines
Limitations: bounded model per the assumptions; one round trip over one region; what one operation unmakes the other must remake exactly, and nothing beyond that is claimed; evidence class E0: unverified pending the central run

Reproduction Command: cargo kani -p civ-vmm --harness proof_split_coalesce_roundtrip_neutral
