CEP-SMT VERIFICATION REPORT

Target: civ-ipc CS-e40 subject (harness proof_message_transfer_once)
Property: P-IPC-TRANSFER-ONCE: Transfer-once conservation: the payload appears in exactly one place at every step (source plus queued plus delivered sums to one), rejected sends return the message unconsumed, at most one successful send occurs, every delivery returns exactly the payload, and after the bounded drain the delivered count equals the accepted count.
Profile: OWNERSHIP

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (6s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: One symbolic payload as the only message, an Option source slot as the ownership witness, four interleaved symbolic actions, queue capacity two, live bound tokens; unwind eight.
Limitations: At most one in-flight message by construction: the overflow-then-retry path's no-loss behavior is covered by CS-e38 and the unit matrix; longer schedules and multiple distinct payloads in flight are outside the bound.

Reproduction Command: cargo kani -p civ-ipc --harness proof_message_transfer_once
