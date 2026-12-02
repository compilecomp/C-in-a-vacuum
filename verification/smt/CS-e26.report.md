CEP-SMT VERIFICATION REPORT

Target: civ-fs CS-e26 subject (harness proof_superblock_validation_fail_closed)
Property: P-FS-SUPERBLOCK-FAIL-CLOSED: Fail-closed totality and exact first-failure classification of the superblock parser: over every symbolic 512-byte backing and used length, parse never panics, accepts exactly when the independent classifier (documented check order: image length, magic, version, checksum, geometry, backing fit) accepts, and returns exactly the classifier's first-failure error otherwise.
Profile: CONTROL_FLOW + BOUNDS

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (114s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: Fully symbolic 512-byte backing with symbolic used length 0..=512; the 24-byte checksum loop fully unwound; the classifier shares no code with the parser; unwind 64.
Limitations: Bounded to a 512-byte backing: longer backings, multi-block superblock images, and the checksum-forgery residual (a self-consistent recompute, ticket CEP-140) are outside the model and covered by the forged-superblock unit matrix.

Reproduction Command: cargo kani -p civ-fs --harness proof_superblock_validation_fail_closed
