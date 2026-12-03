CEP-SMT VERIFICATION REPORT

Target: civ-vmm proof_split_tlb_full_is_transactional (registry entry MEM-b21)
Property: P-VMM-SPLIT-ABORT: a 2 MiB split whose invalidation ring is full aborts with TlbFull and every reachable byte is unchanged (the whole backing equals the pre-split snapshot, the accounting is unchanged, the ring still holds exactly its 16-event fill, the leaf still answers queries), and after a drain the same split succeeds, gains exactly one table, and queues exactly one event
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

Assumptions: four-table arena; a concrete canonical 2 MiB-aligned va and in-window above-pool pa (the refusal property is state-based, not input-based) with symbolic validated flags; the ring is filled with 16 events through the same ring the operations enqueue into (the crate-internal field), which models the pending state the operations can legitimately reach; unwind 2100
Limitations: bounded model per the assumptions; the direct ring fill models the 16-event pending state without 16 prior walks; the whole-word comparison is the strongest observable form of state preservation; evidence class E0: unverified pending the central run

Reproduction Command: cargo kani -p civ-vmm --harness proof_split_tlb_full_is_transactional
