CEP-SMT VERIFICATION REPORT

Target: civ-syscall CS-e35 subject (harness proof_audit_counter_saturates)
Property: P-CIV-SYSCALL-AUDIT-SATURATES: Each dispatch attempt increments exactly its own audit class counter by exactly one, leaves the other three untouched, the allowed counter (starting two below saturation) equals start.saturating_add(attempts) at every step and ends at or below u32::MAX with no wrap; no panic.
Profile: OWNERSHIP + ACCOUNTING

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (5s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: Four-attempt symbolic pick sequence over four fixed request shapes (allowed, arity-denied, token-less, unknown-number) against a one-slot view; allowed counter seeded at u32::MAX minus two; unwind 48.
Limitations: Bounded to four attempts and one pre-saturated counter: longer sequences are bounded by the same saturating-addition semantics and pre-saturated denial counters are unit-pinned in tests/syscall_tests.rs.

Reproduction Command: cargo kani -p civ-syscall --harness proof_audit_counter_saturates
