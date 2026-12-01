CEP-SMT VERIFICATION REPORT

Target: civ-heap proof_size_class_table_total (registry entry MEM-b12)
Property: P-HEAP-CLASSES: class_index_for_size classifies zero as ZeroSizedRequest, above-max as RequestTooLarge, and every other request as a class whose size covers it minimally; object_size_for_class resolves every index below CLASS_COUNT to a power of two in 8..=2048 and rejects every other index with InvalidArgument; no panic over the full spaces
Profile: CONTROL_FLOW

Solver: Kani bounded model checking (recorded run)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central run 2026-12-01, kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): 0 of 38 failed; log verification/evidence/kani/ (central-run-results.tsv)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: beyond the declared bounds

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a

Assumptions: full usize request space and full u32 class-index space; the doubling scan is bounded at 8 iterations by the rejection ordering
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-heap --harness proof_size_class_table_total
