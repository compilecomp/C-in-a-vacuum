CEP-SMT VERIFICATION REPORT

Target: civ-pmm::alloc_exhaustion_and_uniqueness (harness proof_alloc_exhaustion_and_uniqueness)
Property: P-MM-UNIQ: allocation yields distinct frames; exhaustion is exact; free-then-alloc reuses the exact freed frame
Profile: OWNERSHIP + ACCOUNTING

Solver: Kani 0.68.0 bounded model checking (recorded run 2026-12-01)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: RUN RESOURCE-LIMITED (recorded cargo kani run, 2026-12-01, environment 2 vCPU/4 GiB): not reached in the recorded workspace run (environment budget); property NOT established by the recorded run and NOT claimed; rerun on a larger runner to discharge
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: partial (solver aborted or timed out before completing the bounded search; see the per-harness log)
Pruned Paths: n/a (no completed search; environment-limited run)
Unexplored Paths: Multi-word windows covered by unit tests; unbounded universality not claimed

Counterexample: none reported within the explored budget; property NOT established and NOT claimed
Minimized Counterexample: n/a (no completed search)

Assumptions: count in 1..=64; single-word backing; PROOF_BASE frame-aligned
Limitations: bounded model per the assumptions; evidence class E2 (expected): all modeled paths within bounds satisfy the property; property NOT established by the recorded run and NOT claimed

Reproduction Command: cargo kani -p civ-pmm --harness proof_alloc_exhaustion_and_uniqueness

