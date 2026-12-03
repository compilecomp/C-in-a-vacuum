CEP-SMT VERIFICATION REPORT

Target: civ-vmm proof_translate_fail_closed_outside_grants (registry entry MEM-b24)
Property: P-MEM-DMA-FAIL-CLOSED: with one symbolic page granted, every distinct symbolic canonical aligned device address outside the grant refuses translate with the typed NotMapped error (design.md 4.5 no unauthorized DMA access, the observable form)
Profile: CONTROL_FLOW + BOUNDS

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

Assumptions: four-table arena; one granted symbolic page; a symbolic distinct canonical aligned probe; unwind 2100
Limitations: bounded model per the assumptions; single-grant states only (the window-surface twins are MEM-b30/b31); evidence class E0: unverified pending the central run

Reproduction Command: cargo kani -p civ-vmm --harness proof_translate_fail_closed_outside_grants
