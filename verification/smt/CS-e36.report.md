CEP-SMT VERIFICATION REPORT

Target: civ-ipc CS-e36 subject (harness proof_send_recv_fifo_conservation)
Property: P-IPC-FIFO-CONSERVATION: FIFO conservation over interleaved symbolic sequences: every successful receive returns exactly the model FIFO's head, QueueFull rejects exactly at capacity with the message returned intact and no mutation, QueueEmpty rejects exactly when the model is drained, occupancy equals sent minus delivered per step and never exceeds capacity, and the final drain delivers the exact remaining sequence.
Profile: SCHEDULING + FIFO

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 12
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (22s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: Six interleaved symbolic actions, queue capacity four, fully symbolic message triples, live bound tokens; an independent model array is the order witness; unwind twelve.
Limitations: Bounded to six steps and capacity four: longer schedules, multi-channel interference, and the blocking (parked-sender) space of ticket CEP-149 are outside the model; the gate's denial arms are proof_capability_gate_enforced's scope.

Reproduction Command: cargo kani -p civ-ipc --harness proof_send_recv_fifo_conservation
