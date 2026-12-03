CEP-SMT VERIFICATION REPORT

Target: civ-vmm proof_translate_covering_leaf_offset (registry entry MEM-b33)
Property: P-MEM-TRANSLATE-COVERING-LEAF-OFFSET: a symbolic in-page offset of a mapped device page translates to the page's base physical address and its permissions (the leaf-base contract)
Profile: BOUNDS + CONTROL_FLOW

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

Assumptions: four-table arena; one granted symbolic page; symbolic offset strictly below the page size; unwind 2100
Limitations: bounded model per the assumptions; evidence class E0: unverified pending the central run

Reproduction Command: cargo kani -p civ-vmm --harness proof_translate_covering_leaf_offset
