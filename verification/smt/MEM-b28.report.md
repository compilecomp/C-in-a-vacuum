CEP-SMT VERIFICATION REPORT

Target: civ-vmm proof_unmap_iova_ring_full_transactional (registry entry MEM-b28)
Property: P-MEM-DEVICE-UNMAP-RING-FULL-TXN: a device unmap whose ring is full aborts with the typed IotlbFull error and every reachable byte is unchanged (whole-word backing comparison, unchanged accounting and registry, the mapping intact); after a drain the same unmap succeeds and queues exactly one event
Profile: TRANSACTIONALITY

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

Assumptions: four-table arena; concrete canonical aligned iova and in-window above-pool pa (the refusal property is state-based); the ring filled with IOTLB_RING_CAPACITY events directly; unwind 2100
Limitations: bounded model per the assumptions; the direct ring fill models the 16-event pending state the operations can legitimately reach; evidence class E0: unverified pending the central run

Reproduction Command: cargo kani -p civ-vmm --harness proof_unmap_iova_ring_full_transactional
