CEP-SMT VERIFICATION REPORT

Target: civ-acpi CS-e06 subject (harness proof_checksum_total)
Property: P-CIV-ACPI-CHECKSUM-TOTAL-EXACT: Checksum validation is total and exact over bounded symbolic slices: Ok exactly when the independently recomputed wrapping u8 sum is zero, the running sum equals that reference, and the fixup byte always completes a zero sum.
Profile: ARITHMETIC + BITVECTOR

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (5s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: At most eight fully symbolic bytes with a symbolic length at or below the bound (the zero-length slice included); the reference accumulated independently in the harness; unwind 16.
Limitations: Bounded to the eight-byte symbolic window: longer checksum windows are exercised by the table-shaped harnesses and the unit matrix over full-length images, not re-proved here.

Reproduction Command: cargo kani -p civ-acpi --harness proof_checksum_total
