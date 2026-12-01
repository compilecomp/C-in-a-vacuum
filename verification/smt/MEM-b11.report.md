CEP-SMT VERIFICATION REPORT

Target: civ-heap proof_construction_fail_closed (registry entry MEM-b11)
Property: P-HEAP-CONSTRUCT: SlabConfig::new plus Slab::new returns Ok exactly for structurally valid configurations (aligned size in 16..=512, nonzero capacity within the u32 ceiling, exact backing and metadata lengths) and a typed error otherwise, with no panic and no backing write on any rejection
Profile: CONTROL_FLOW + BOUNDS

Solver: Kani bounded model checking (recorded run attempt; environment-limited)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: RUN RESOURCE-LIMITED (recorded central run 2026-12-01, kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): harness proof_construction_fail_closed; solver aborted during propositional reduction (construction over symbolic usize geometry); property NOT established by this run and NOT claimed; rerun on a larger runner to discharge
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: partial (solver aborted or timed out before completing the bounded search; see the per-harness log)
Pruned Paths: n/a (no completed search; environment-limited run)
Unexplored Paths: beyond the declared bounds

Counterexample: none reported within the explored budget; property NOT established and NOT claimed
Minimized Counterexample: n/a

Assumptions: symbolic object size <= 520, capacity <= 2, backing use length <= 1040, metadata use length <= 2, security modes off; sentinel byte 0x5A pins the no-write-on-rejection property
Limitations: bounded model per the assumptions; evidence class E0: registered, run attempted, environment-limited (honest non-claim); property NOT established by the recorded run and NOT claimed

Reproduction Command: cargo kani -p civ-heap --harness proof_construction_fail_closed
