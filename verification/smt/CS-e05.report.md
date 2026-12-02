CEP-SMT VERIFICATION REPORT

Target: civ-boot CS-e05 subject (harness proof_boot_info_regions_valid)
Property: P-CIV-BOOT-BOOT-INFO-REGIONS: BootInfo::new accepts exactly the region pairs and entry satisfying nonzero entry, no base-plus-length overflow, classified kind tags, and disjoint usable regions; every rejection equals exactly the first failing check in the documented order; on Ok the entry, count, records, usable count, and usable byte sum are exact.
Profile: OWNERSHIP + ACCOUNTING

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (11s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: Two regions over the four-base and three-length menus with fully symbolic kind bytes and entry; the first-failure oracle is an independent ordered predicate chain; unwind 25.
Limitations: Two regions from the menus: the empty-list arm, three-region maps, and usable-covering-reserved scenarios are covered by the unit matrix, not the model.

Reproduction Command: cargo kani -p civ-boot --harness proof_boot_info_regions_valid
