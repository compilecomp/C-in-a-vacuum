CEP-SMT VERIFICATION REPORT

Target: civ-acpi CS-e09 subject (harness proof_madt_walk_terminates_exact)
Property: P-CIV-ACPI-MADT-WALK-TERMINATES-EXACT: The MADT entry walk terminates exactly over a fully symbolic four-byte region: acceptance holds exactly when the region decomposes into whole unknown-typed entries (one four-byte or two two-byte), sub-header lengths are exactly BadLength, overrunning lengths are exactly EntryOverrun, and on acceptance the consumed byte count equals the region (the structural termination statement).
Profile: INVARIANT + BOUNDS

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: RUN RESOURCE-LIMITED (timeout 330s in the 2 vCPU/3 GiB central environment)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: paths explored until the environment budget was exhausted (honest non-claim per CEP-SMT-01 2.3)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: A forty-eight-byte image with fixed header, fixed fields, and a construction-time checksum fixup; the four-byte entry region fully symbolic (no known entry type fits it, so acceptance is the unknown-skip decomposition); unwind 64.
Limitations: No known entry type fits the modeled region: the decoded-entry arms (local APIC, I/O APIC, source override), the alignment and capacity arms, and longer streams are covered by the unit matrix and the I/O-APIC harness, not this model.

Reproduction Command: cargo kani -p civ-acpi --harness proof_madt_walk_terminates_exact
