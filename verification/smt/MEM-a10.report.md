CEP-SMT VERIFICATION REPORT

Target: civ-pmm::alloc_exhaustion_and_uniqueness (harness proof_alloc_exhaustion_and_uniqueness)
Property: P-MM-UNIQ: allocation yields distinct frames; exhaustion is exact; free-then-alloc reuses the exact freed frame
Profile: OWNERSHIP + ACCOUNTING

Solver: Kani 0.68.0 bounded model checking (recorded run 2026-12-01)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0; logs in verification/evidence/kani/
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: RUN RESOURCE-LIMITED (recorded run 2026-12-01, environment 2 vCPU/4 GiB): not reached in the recorded workspace run (environment budget); per CEP-SMT-01 2.3 this is a failure of the run and is NOT reported as success; the property remains unestablished pending a larger runner
SAT / UNSAT / UNKNOWN / TIMEOUT /
BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: recorded at proof time by cargo kani
Pruned Paths: input-domain restriction per the assumptions below; pruning preserves all executions relevant to the property
Unexplored Paths: Multi-word windows covered by unit tests; unbounded universality not claimed

Counterexample: none reached (the recorded run did not complete; no conclusion is drawn)
Minimized Counterexample: n/a (run did not complete) none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)

Assumptions: count in 1..=64; single-word backing; PROOF_BASE frame-aligned
Limitations: Evidence class: E0 (recorded run incomplete in this environment): property not established by the recorded run. Multi-word windows covered by unit tests; unbounded universality not claimed

Reproduction Command: cargo kani -p civ-pmm --harness proof_alloc_exhaustion_and_uniqueness

