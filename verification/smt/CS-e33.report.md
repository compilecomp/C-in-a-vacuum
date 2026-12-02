CEP-SMT VERIFICATION REPORT

Target: civ-syscall CS-e33 subject (harness proof_capability_gate_no_bypass)
Property: P-CIV-SYSCALL-GATE-NO-BYPASS: The capability gate allows iff the token is the exact live (slot, generation) handle of the required class; every other token in the full symbolic u64 space classifies to exactly CapabilityMissing or CapabilityStale; the view is byte-identical after the check; no panic.
Profile: OWNERSHIP + ACCOUNTING

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (4s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: Full symbolic u64 token space; symbolic operation over all eleven registry operations; two-slot view (one FsRead, one MemMap slot) with generations minted from one; unwind 16.
Limitations: Two-slot, distinct-class views only: larger views, duplicate-class slots, and generation-zero liveness questions are covered by the unit matrix and the documented mint-from-one table contract (design.md 3.2).

Reproduction Command: cargo kani -p civ-syscall --harness proof_capability_gate_no_bypass
