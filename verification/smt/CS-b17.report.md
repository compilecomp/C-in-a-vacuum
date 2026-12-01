CEP-SMT VERIFICATION REPORT

Target: civ-sched proof_enqueue_dequeue_conservation (registry entry CS-b17)
Property: P-CS-CONSERVATION: every dequeued identifier was previously enqueued; the full drain returns exactly the queued multiset once each; runnable_count reaches exactly zero after the drain; no panic within the bound
Profile: OWNERSHIP + ACCOUNTING

Solver: Kani bounded model checking (recorded run attempt; environment-limited)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: RUN RESOURCE-LIMITED (recorded central run 2026-12-01, kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): harness proof_enqueue_dequeue_conservation; equation size of the fixed 16x64 geometry exceeds the solver budget after the from_zeroed fill-loop repair; property NOT established by this run and NOT claimed; rerun on a larger runner to discharge
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: partial (solver aborted or timed out before completing the bounded search; see the per-harness log)
Pruned Paths: n/a (no completed search; environment-limited run)
Unexplored Paths: beyond the declared bounds

Counterexample: none reported within the explored budget; property NOT established and NOT claimed
Minimized Counterexample: n/a

Assumptions: 3 nondeterministic operations (enqueue at symbolic u8 level over the full range, or dequeue); symbolic u64 identifiers (duplicates model the DuplicateThread rejection); full PRIORITY_LEVELS * CAPACITY_PER_LEVEL = 1024-slot backing; PROOF_OPS = 3
Limitations: bounded model per the assumptions; evidence class E0: registered, run attempted, environment-limited (honest non-claim); property NOT established by the recorded run and NOT claimed

Reproduction Command: cargo kani -p civ-sched --harness proof_enqueue_dequeue_conservation
