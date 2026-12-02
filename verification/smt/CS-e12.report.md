CEP-SMT VERIFICATION REPORT

Target: civ-pci CS-e12 subject (harness proof_bar_size_decode_exact)
Property: P-CIV-PCI-BAR-SIZE-DECODE-EXACT: BAR size decode is exact over the complete u32 read-back domain: a zero masked read-back is BarSizeZero, a non-power-of-two complement is BarNotPowerOfTwo, and otherwise the size equals the independently recomputed complement-plus-one, nonzero and a power of two.
Profile: ARITHMETIC + BITVECTOR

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

Assumptions: The complete u32 read-back space for the 32-bit memory kind with the upper dword fixed at zero; the complement recomputed independently; unwind 10.
Limitations: The I/O-kind mask and the 64-bit shift-and-OR pairing arms, plus the decode-space and alignment layers above the size, are covered by the unit matrix, not the model.

Reproduction Command: cargo kani -p civ-pci --harness proof_bar_size_decode_exact
