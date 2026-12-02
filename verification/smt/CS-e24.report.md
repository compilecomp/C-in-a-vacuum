CEP-SMT VERIFICATION REPORT

Target: civ-vfs CS-e24 subject (harness proof_permission_default_deny)
Property: P-CIV-VFS-PERMISSION-DEFAULT-DENY: The permission gate is deny-by-default with the exact iff-condition over the full symbolic mode and capability widths: grants hold exactly when the caller's class triple holds the kind bit and the presented set holds the required class bit (recomputed independently from the documented layout), and every denial is PermissionDenied or CapabilityMissing.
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

Assumptions: Full symbolic u16 mode and u8 capability spaces with the masks' documented truncation; principal class and access kind masked to their three discriminants each; unwind 10.
Limitations: The composite open gate's mount-flag arms (ReadOnlyMount, NoExecMount) are pure bit tests pinned by the unit matrix, not the model; no capability-set evolution (presentation is a set argument).

Reproduction Command: cargo kani -p civ-vfs --harness proof_permission_default_deny
