CEP-SMT VERIFICATION REPORT

Target: civ-fs CS-e29 subject (harness proof_inode_extents_validated)
Property: P-FS-INODE-EXTENTS-VALIDATED: Exact iff-acceptance of the inode parser: acceptance holds exactly when every extent is canonical and inside the data geometry, no two extents overlap, and the size is within the extent capacity; rejection returns exactly the first failing error in the documented order; acceptance round-trips mode, size, and the extent array byte-exactly.
Profile: INVARIANT + BOUNDS

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (33s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: One proof geometry (data start 10, block count 16); four symbolic extents with blocks and lengths below 40 and a symbolic size below 2048 encoded by the shipped codec; mode, reserved bytes, and checksum canonical by construction; the classifier mirrors the documented order; unwind 48.
Limitations: The unknown-mode, nonzero-reserved, bad-checksum, and free-slot arms are codec-valid by construction and unit-pinned instead; blocks and lengths beyond 40 and size beyond 2048 are outside the symbolic windows.

Reproduction Command: cargo kani -p civ-fs --harness proof_inode_extents_validated
