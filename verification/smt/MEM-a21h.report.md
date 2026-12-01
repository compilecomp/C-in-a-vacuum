CEP-SMT VERIFICATION REPORT

Target: civ-pmm::find_zero_run (harness proof_fused_run_matches_reference)
Property: P-MM-FUSED-EQ: the fused run search returns the lowest origin hosting the run, agreeing with a naive first-fit reference over the bounded model (ticket CEP-12 repair equivalence)
Profile: CONTROL_FLOW + BOUNDS

Solver: Kani 0.68.0 bounded model checking (recorded run 2026-12-01)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: RUN RESOURCE-LIMITED (recorded cargo kani run, 2026-12-01, environment 2 vCPU/4 GiB): CBMC out of memory in the recording environment; property NOT established by the recorded run and NOT claimed; rerun on a larger runner to discharge
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: partial (solver aborted or timed out before completing the bounded search; see the per-harness log)
Pruned Paths: n/a (no completed search; environment-limited run)
Unexplored Paths: multi-word bitmaps (cyclic) beyond the two-word bound and multi-word windows (fused) beyond the single-word bound; covered by the adversarial unit matrices

Counterexample: none reported within the explored budget; property NOT established and NOT claimed
Minimized Counterexample: n/a (no completed search)

Assumptions: one bitmap word (64 bits); symbolic word contents; from <= limit <= 64; run_len in 1..=64
Limitations: bounded model per the assumptions; evidence class E2 (expected): all modeled paths within bounds satisfy the property; property NOT established by the recorded run and NOT claimed

Reproduction Command: cargo kani -p civ-pmm --harness proof_fused_run_matches_reference

