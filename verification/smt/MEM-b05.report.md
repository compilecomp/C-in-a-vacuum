CEP-SMT VERIFICATION REPORT

Target: civ-vmm proof_unmap_queues_exactly_one_invalidation (registry entry MEM-b05)
Property: P-VMM-TLBINV: a fresh map queues nothing; each successful unmap or protect queues exactly one event for the affected address with the right reason; a failed unmap (NotMapped) queues nothing; drains are FIFO with exactly one generation bump per non-empty drain
Profile: CONTROL_FLOW + ACCOUNTING

Solver: Kani bounded model checking (recorded run attempt; environment-limited)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: RUN RESOURCE-LIMITED (recorded central run 2026-12-01, kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): harness proof_unmap_queues_exactly_one_invalidation; TLB-invalidation queue accounting exceeds the solver budget (250 s timeout); property NOT established by this run and NOT claimed; rerun on a larger runner to discharge
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: partial (solver aborted or timed out before completing the bounded search; see the per-harness log)
Pruned Paths: n/a (no completed search; environment-limited run)
Unexplored Paths: beyond the declared bounds

Counterexample: none reported within the explored budget; property NOT established and NOT claimed
Minimized Counterexample: n/a

Assumptions: four-table arena; one mapped symbolic page plus a symbolic absent page constrained to a different page table; symbolic replacement flags for the protect arm
Limitations: bounded model per the assumptions; evidence class E0: registered, run attempted, environment-limited (honest non-claim); property NOT established by the recorded run and NOT claimed

Reproduction Command: cargo kani -p civ-vmm --harness proof_unmap_queues_exactly_one_invalidation
