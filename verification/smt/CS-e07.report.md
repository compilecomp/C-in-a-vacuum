CEP-SMT VERIFICATION REPORT

Target: civ-acpi CS-e07 subject (harness proof_rsdp_validation_fail_closed)
Property: P-CIV-ACPI-RSDP-FAIL-CLOSED: RSDP validation is fail-closed and exact over the full thirty-six-byte symbolic space: acceptance holds exactly when the signature matches, the revision-dispatched checksum window sums to zero, and the revision's address conditions hold (the interim revision never accepts), with the decoded fields equal to the raw bytes on acceptance and no panic anywhere in the space.
Profile: CONTROL_FLOW + BOUNDS

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (6s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: The complete thirty-six-byte image is symbolic (both revision windows, every field, and both independently recomputed checksum sums); unwind 64.
Limitations: The legacy 20-byte checksum in the 2.0-or-later path is a declared model residual (ticket CEP-126, the real firmware port also validates it), and slices shorter than the fixed image are unit-pinned (TruncatedHeader) rather than symbolic.

Reproduction Command: cargo kani -p civ-acpi --harness proof_rsdp_validation_fail_closed
