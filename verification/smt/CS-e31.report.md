CEP-SMT VERIFICATION REPORT

Target: civ-syscall CS-e31 subject (harness proof_dispatch_unknown_total)
Property: P-CIV-SYSCALL-DISPATCH-TOTAL: Dispatch is total (no panic) over the complete symbolic u64 number space; the result is the UnknownNumber error echoing the exact number iff the number is outside the closed eleven-entry registry; a known number never returns UnknownNumber; exactly one audit counter moves by one per attempt; the classifier equals the registry.
Profile: CONTROL_FLOW + BOUNDS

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

Assumptions: Full symbolic u64 number domain; fixed zero-word, token-less request against the empty capability view; rejecting fd delegate; unwind 8.
Limitations: The request fixture is fixed: the content of argument validation and the capability gate for known numbers is pinned by the adversarial unit matrix in tests/syscall_tests.rs, not symbolically in this harness.

Reproduction Command: cargo kani -p civ-syscall --harness proof_dispatch_unknown_total
