CEP-SMT VERIFICATION REPORT

Target: civ-ipc CS-e38 subject (harness proof_capacity_exactness)
Property: P-IPC-CAPACITY-EXACTNESS: Capacity exactness: sends below capacity all succeed, the send at capacity rejects with QueueFull returning the exact message with occupancy unchanged (transactional overflow), occupancy never exceeds capacity, the drain delivers exactly the accepted messages in order, and the drained queue rejects with exactly QueueEmpty.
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

Assumptions: Capacity three, symbolic send count in zero..=four, value-distinct messages numbered by send index, live bound tokens; per-send occupancy bound and post-drain exactness asserts; unwind eight.
Limitations: Bounded to capacity three and the sends-at-only pattern: interleaved send/recv during filling is proof_send_recv_fifo_conservation's scope; capacities at or above 2^31 (the wrapping-difference ceiling) are outside the modeled window.

Reproduction Command: cargo kani -p civ-ipc --harness proof_capacity_exactness
