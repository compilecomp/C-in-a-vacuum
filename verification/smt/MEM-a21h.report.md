CEP-SMT VERIFICATION REPORT

Target: civ-pmm::find_zero_run (harness proof_fused_run_matches_reference)
Property: P-MM-FUSED-EQ: the fused run search returns the lowest origin hosting the run, agreeing with a naive first-fit reference over the bounded model (ticket CEP-12 repair equivalence)
Profile: CONTROL_FLOW + BOUNDS

Solver: Kani 0.68.0 bounded model checking (recorded run 2026-12-01)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0; logs in verification/evidence/kani/
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: RUN RESOURCE-LIMITED (recorded run 2026-12-01, environment 2 vCPU/4 GiB): CBMC out of memory in the recording environment; per CEP-SMT-01 2.3 this is a failure of the run and is NOT reported as success; the property remains unestablished pending a larger runner
SAT / UNSAT / UNKNOWN / TIMEOUT /
BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: recorded at proof time by cargo kani
Pruned Paths: input-domain restriction per the assumptions below; pruning preserves all executions relevant to the property
Unexplored Paths: multi-word bitmaps (cyclic) beyond the two-word bound and multi-word windows (fused) beyond the single-word bound; covered by the adversarial unit matrices

Counterexample: none reached (the recorded run did not complete; no conclusion is drawn)
Minimized Counterexample: n/a (run did not complete)

Assumptions: one bitmap word (64 bits); symbolic word contents; from <= limit <= 64; run_len in 1..=64
Limitations: Evidence class: E0 (recorded run incomplete in this environment): property not established by the recorded run. Bounded model per the assumptions; word counts bounded as declared

Reproduction Command: cargo kani -p civ-pmm --harness proof_fused_run_matches_reference

