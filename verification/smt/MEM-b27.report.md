CEP-SMT VERIFICATION REPORT

Target: civ-vmm proof_exactly_one_iotlb_event (registry entry MEM-b27)
Property: P-MEM-IOTLB-EXACTLY-ONE: one completed device unmap queues exactly one DmaUnmapped event naming the exact address, and the drained event's address and kind are exact (design.md 5.4.3, the device invalidation obligation in its observable form)
Profile: ACCOUNTING + CONTROL_FLOW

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

Assumptions: four-table arena; symbolic canonical aligned iova; symbolic in-window above-pool pa; symbolic validated permissions; unwind 2100
Limitations: bounded model per the assumptions; evidence class E0: unverified pending the central run

Reproduction Command: cargo kani -p civ-vmm --harness proof_exactly_one_iotlb_event
