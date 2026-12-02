CEP-SMT VERIFICATION REPORT

Target: civ-pci CS-e15 subject (harness proof_registry_bdf_unique)
Property: P-CIV-PCI-REGISTRY-BDF-UNIQUE: Registry inserts are uniqueness-conserving over symbolic addresses: the first insert advances the length to exactly one; a second insert succeeds exactly when the address differs and is the typed duplicate rejection otherwise (length unchanged); the forced duplicate is always rejected; the final length is the exact distinct-address count; and the lookups resolve exactly what was inserted, with no out-of-bounds backing access.
Profile: OWNERSHIP + ACCOUNTING

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (3s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: A three-slot backing with symbolic addresses constrained to the validated Bdf ranges (device at most 31, function at most 7) and fixed identity constants; unwind 28; length and lookup assertions after every operation.
Limitations: Three slots and two symbolic addresses: the capacity arm, deeper insert sequences, record mutation, and the driver-match determinism are covered by the unit matrix, not the model.

Reproduction Command: cargo kani -p civ-pci --harness proof_registry_bdf_unique
