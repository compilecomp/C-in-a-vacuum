CEP-SMT VERIFICATION REPORT

Target: civ-vmm proof_dma_window_revocation_transactional (registry entry MEM-b29)
Property: P-MEM-WINDOW-REVOKE-ROUNDTRIP: granting and revoking a bounded symbolic window returns the exact granted record verbatim, the registry count returns to zero, and exactly one DmaWindowRevoked event naming the base is pending and drained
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

Assumptions: four-table arena; fixed canonical aligned base; symbolic whole-page length up to sixty-four pages; symbolic validated permissions; unwind 2100
Limitations: bounded model per the assumptions; single-window sequences only; evidence class E0: unverified pending the central run

Reproduction Command: cargo kani -p civ-vmm --harness proof_dma_window_revocation_transactional
