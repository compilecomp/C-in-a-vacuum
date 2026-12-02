CEP-SMT VERIFICATION REPORT

Target: civ-acpi CS-e10 subject (harness proof_ioapic_entries_decoded)
Property: P-CIV-ACPI-IOAPIC-DECODE-EXACT: A single I/O-APIC entry is accepted exactly when its MMIO address is word-aligned (exactly the BadAlignment arm otherwise), and on acceptance the decoded entry preserves the identifier, address, and GSI base byte-exactly as encoded.
Profile: ARITHMETIC + BITVECTOR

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

Assumptions: A fifty-six-byte image with fixed header, fixed fields, a fixed entry type and exact length, and a construction-time checksum fixup; the identifier, address, and GSI base fully symbolic with the alignment test mirrored from the raw address; unwind 64.
Limitations: Single-entry scope: multi-entry streams, the walk's structural arms, and the other two consumed entry types are covered by the unit matrix and the walk harness, not this model.

Reproduction Command: cargo kani -p civ-acpi --harness proof_ioapic_entries_decoded
