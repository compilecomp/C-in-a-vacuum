CEP-SMT VERIFICATION REPORT

Target: civ-sync::wait_queue_fifo_wake (harness proof_wait_queue_fifo_wake)
Property: P-SYNC-FIFO: every successful push appends to the expected FIFO order, every pop returns the expected front, the queue length equals the independent mirror length after every step, and a final wake_n drains the queue in exactly the push order
Profile: CONTROL_FLOW + ACCOUNTING

Solver: Kani bounded model checking (recorded run)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central run 2026-12-01, kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): 0 of 307 failed; log verification/evidence/kani/ (central-run-results.tsv)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: Sequences longer than four, queues beyond four slots, and wake buffers other than the drained size are outside the model; the ring wrap is additionally covered by unit test test_wait_queue_fifo_wrap_and_exhaustion

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a (no violating path within the completed bounds)

Assumptions: 4-slot ring over caller backing; 4 symbolic operations; symbolic u64 ids over the full range (duplicates exercise the typed refusals); independent FIFO mirror maintained by the harness
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only
Reproduction Command: cargo kani -p civ-sync --harness proof_wait_queue_fifo_wake
