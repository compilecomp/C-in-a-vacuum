CEP-SMT VERIFICATION REPORT

Target: civ-vfs CS-e25 subject (harness proof_mount_longest_prefix)
Property: P-CIV-VFS-MOUNT-LONGEST-PREFIX: Mount lookup returns exactly the longest matching prefix over bounded symbolic paths: the winning identifier, subpath offset, and subpath count equal the independent reference's, the winning prefix matches the path component-for-component below the offset, relative paths fail closed as NotAbsolute, and bounded-alphabet parse failures are exactly the EmptyComponent arm.
Profile: CONTROL_FLOW + BOUNDS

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

Assumptions: The fixed three-mount table (root, /a read-only, /b) in identifier order; six symbolic bytes over the four-symbol alphabet with a symbolic length from one; unwind 30.
Limitations: Bounded to the four-symbol alphabet and six-byte paths, and to the fixed table: insertion-validation arms, nested-prefix rejection, and longer component sequences are covered by the unit matrix, not the model.

Reproduction Command: cargo kani -p civ-vfs --harness proof_mount_longest_prefix
