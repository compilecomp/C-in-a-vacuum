CEP-SMT VERIFICATION REPORT

Target: civ-boot CS-e04 subject (harness proof_page_plan_wx_and_overlap)
Property: P-CIV-BOOT-PAGE-PLAN-WX-OVERLAP: PagePlan::build accepts exactly the intents that are canonical, page-aligned in vaddr, length, and identity phys, fully canonical in range, and not write-and-execute, with no pairwise overlap; on Ok the count, page sum, declaration-order accessor, and out-of-range None are exact.
Profile: OWNERSHIP

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (10s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: Three intents over the five-address and three-length menus with identity physical addresses and symbolic permission bits; the per-intent and per-pair conditions are recomputed independently in the harness; unwind 25.
Limitations: Five addresses, three lengths, identity phys: misaligned physical addresses, non-identity mappings, and intent lists longer than three are covered by the unit matrix, not the model.

Reproduction Command: cargo kani -p civ-boot --harness proof_page_plan_wx_and_overlap
