CEP-SMT VERIFICATION REPORT

Target: civ-vmm proof_map_unmap_iova_inverse (registry entry MEM-b23)
Property: P-MEM-DEVICE-MAP-UNMAP-INVERSE: over symbolic canonical aligned iova, in-window above-pool pa, and validated permissions, the device map makes translate exact, the unmap returns the exact (pa, permissions) record, the accounting returns to the baseline, and exactly one DmaUnmapped event is pending
Profile: TRANSACTIONALITY + ACCOUNTING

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

Assumptions: four-table arena; symbolic canonical 4 KiB-aligned device address; symbolic in-window above-pool physical target; symbolic validated permissions; unwind 2100 covers the arena-construction pass
Limitations: bounded model per the assumptions; evidence class E0: unverified pending the central run

Reproduction Command: cargo kani -p civ-vmm --harness proof_map_unmap_iova_inverse
