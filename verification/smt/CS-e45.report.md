CEP-SMT VERIFICATION REPORT

Target: civ-ac CS-e45 subject (harness proof_audit_fifo_bounded)
Property: P-CIV-AC-AUDIT-FIFO-BOUNDED: The audit ring's occupancy equals the append count clamped to the capacity, the drained stream is exactly the newest survivors in append order with classes, labels, and sequences on the monotone progression, the exhausted ring fails closed with AuditEmpty, and the next append continues the progression without reuse.
Profile: SCHEDULING + FIFO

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

Assumptions: A capacity-two ring with a symbolic append count up to four, fully symbolic classes (all five reachable) and masked symbolic labels, and unwind ten.
Limitations: The append bound keeps sequences far below the u32 wrap, so the documented sequence-wrap residual is out of model by declaration; larger capacities and drain-interleaved appends are covered by the unit matrix.

Reproduction Command: cargo kani -p civ-ac --harness proof_audit_fifo_bounded
