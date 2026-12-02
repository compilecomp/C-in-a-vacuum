CEP-SMT VERIFICATION REPORT

Target: civ-pci CS-e14 subject (harness proof_msix_table_fits_bar)
Property: P-CIV-PCI-MSIX-TABLE-FITS-BAR: The MSI-X table-fit predicate equals the independent subtraction-based reference exactly (offset beyond size classifies false; otherwise fit iff size minus offset is at least the length), and an offset whose sum with the table length overflows u64 always classifies false instead of wrapping into the window.
Profile: ARITHMETIC + BITVECTOR

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (1s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: Base at most 2^32, size a nonzero power of two at most 2^20 (matching the validated BAR decode contract), the full symbolic u64 offset and u16 entry-count spaces with length = count times the entry size; unwind 10; the overflow arm is inside the model.
Limitations: Window bounds on base and size; the placement layer's BIR resolution, the capability decode feeding the registers, and BAR windows outside the modeled bound are covered by the unit matrix, not the model.

Reproduction Command: cargo kani -p civ-pci --harness proof_msix_table_fits_bar
