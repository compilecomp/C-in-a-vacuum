CEP-SMT VERIFICATION REPORT

Target: civ-sched proof_boost_conserves_multiset (registry entry CS-b19)
Property: P-CS-BOOST: boost_all preserves the multiset of thread identifiers exactly (no loss, no duplication, no forgery); level zero holds exactly the population; every level above zero is empty; the runnable count is unchanged; no panic within the bound
Profile: OWNERSHIP

Solver: Kani bounded model checking (recorded run attempt; environment-limited)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: RUN RESOURCE-LIMITED (recorded central run 2026-12-01, kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): harness proof_boost_conserves_multiset; equation size of the fixed 16x64 geometry exceeds the solver budget after the from_zeroed fill-loop repair; property NOT established by this run and NOT claimed; rerun on a larger runner to discharge
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: partial (solver aborted or timed out before completing the bounded search; see the per-harness log)
Pruned Paths: n/a (no completed search; environment-limited run)
Unexplored Paths: beyond the declared bounds

Counterexample: none reported within the explored budget; property NOT established and NOT claimed
Minimized Counterexample: n/a

Assumptions: 3 symbolic enqueues; full 1024-slot backing; PROOF_ENTRIES = 3; population within the level-zero capacity so the boost must succeed; the BoostOverflow arm is covered by test_boost_preserves_multiset_and_order
Limitations: bounded model per the assumptions; evidence class E0: registered, run attempted, environment-limited (honest non-claim); property NOT established by the recorded run and NOT claimed

Reproduction Command: cargo kani -p civ-sched --harness proof_boost_conserves_multiset
