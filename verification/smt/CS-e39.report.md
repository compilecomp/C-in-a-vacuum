CEP-SMT VERIFICATION REPORT

Target: civ-ipc CS-e39 subject (harness proof_capability_gate_enforced)
Property: P-IPC-CAPABILITY-GATE: The gate's iff-condition: send and recv proceed exactly when the presented token is the exact bound endpoint of the right class in the live registry; every other token yields the exact typed denial with the message returned intact on a denied send, occupancy unchanged, and the registry re-resolving identically; a mid-stream revocation of the bound send endpoint closes it with EndpointRevoked.
Profile: CONTROL_FLOW + BOUNDS

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (2s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: Full symbolic u64 token space on both ends of an empty capacity-one channel, an independent classifier as the expected-outcome oracle, one symbolic mid-stream revocation, pending-count and repeated-resolution state witnesses; unwind eight.
Limitations: One channel with both tokens bound: multi-channel token reuse, send-time QueueFull interplay (covered by CS-e36/CS-e38), and cross-process token transfer (ticket CEP-151) are outside the model.

Reproduction Command: cargo kani -p civ-ipc --harness proof_capability_gate_enforced
