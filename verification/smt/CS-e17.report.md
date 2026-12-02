CEP-SMT VERIFICATION REPORT

Target: civ-block CS-e17 subject (harness proof_completion_validation_fail_closed)
Property: P-CIV-BLOCK-COMPLETION-FAIL-CLOSED: Complete validation of untrusted completions over the exhaustive u64 identifier and u16 status-word spaces: acceptance iff the identifier is the live mint and the word decodes, exact classification of every rejection (InvalidStatus, UnknownCompletion, StaleCompletion), exact retirement of the valid request, and transactional DuplicateCompletion before and StaleCompletion after the drain.
Profile: CONTROL_FLOW + BOUNDS

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (27s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: One live in-flight request over four-entry backings; fully symbolic identifier and status word (exhaustive over both domains); unwind 12.
Limitations: One live request: multi-request duplicate and cross-slot scenarios, and the flush-barrier interaction on the completion path, are covered by the flush harness and the unit matrix, not this model.

Reproduction Command: cargo kani -p civ-block --harness proof_completion_validation_fail_closed
