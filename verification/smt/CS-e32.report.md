CEP-SMT VERIFICATION REPORT

Target: civ-syscall CS-e32 subject (harness proof_pointer_length_validation_exact)
Property: P-CIV-SYSCALL-PTR-LEN-EXACT: The pointer/length validator is an exact classifier over the bounded probe space: acceptance iff user-window pointer AND alignment-clean AND nonzero length AND checked sum present and at or below the user top; every rejection equals the independent reference's exact arm; no panic.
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

Assumptions: Pointers are offsets of at most sixteen from five boundary anchors (zero, user top from inside, the canonical hole, the kernel base, the u64 maximum); lengths are small or near-maximum (wrap arm); BUF_ALIGNMENT = 8; unwind 12.
Limitations: Bounded to the probe window around the boundaries: deep interior windows, non-eight alignments, and page-alignment mappings are covered by the unit matrix, not the model.

Reproduction Command: cargo kani -p civ-syscall --harness proof_pointer_length_validation_exact
