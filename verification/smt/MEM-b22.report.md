CEP-SMT VERIFICATION REPORT

Target: civ-vmm proof_coalesce_refusal_is_transactional (registry entry MEM-b22)
Property: P-VMM-COALESCE-ABORT: both exercised coalesce refusals are transactional: a non-uniform range (one child's permissions replaced) and a partially unoccupied range (one child unmapped) each refuse with NotCoalescible, leave every backing word unchanged, enqueue nothing, and leave the accounting unchanged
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

Assumptions: four-table arena; a concrete canonical 2 MiB-aligned va and in-window above-pool pa with symbolic validated flags; the events of the setup operations are drained before each refusal so the no-new-event claim is exact; the replacement and unmap setup mutations happen before the snapshot; unwind 2100
Limitations: bounded model per the assumptions; two refusal classes on one split range (the 1 GiB class and the remaining content violations are covered by the adversarial matrices MEM-c16 and MEM-c17); evidence class E0: unverified pending the central run

Reproduction Command: cargo kani -p civ-vmm --harness proof_coalesce_refusal_is_transactional
