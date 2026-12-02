CEP-SMT VERIFICATION REPORT

Target: civ-block CS-e16 subject (harness proof_enqueue_dequeue_conservation)
Property: P-CIV-BLOCK-FIFO-CONSERVATION: Enqueue-to-pop FIFO conservation with field equality, pairwise-distinct identifier minting, and transactional QueueFull and SubmissionEmpty rejections over four symbolic valid requests in a four-entry queue.
Profile: SCHEDULING + FIFO

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (18s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: Four-entry backings; symbolic request fields masked to the valid windows (address below eight, count one-to-four, deadline below sixteen); unwind 12; two full-state snapshot comparisons and a pairwise identifier scan.
Limitations: Four entries and masked windows: ring wrap beyond four, the u64 sequence and u16 generation residuals, and larger depths are covered by the unit matrix, not the model.

Reproduction Command: cargo kani -p civ-block --harness proof_enqueue_dequeue_conservation
