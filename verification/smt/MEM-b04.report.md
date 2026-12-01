CEP-SMT VERIFICATION REPORT

Target: civ-vmm proof_double_map_is_transactional (registry entry MEM-b04)
Property: P-VMM-TRANSACTIONAL: mapping over a present entry fails with DoubleMap and every one of the 2048 backing words is unchanged after the refused call; accounting and the pending-event count are unchanged
Profile: OWNERSHIP + ACCOUNTING

Solver: Kani bounded model checking (recorded run attempt; environment-limited)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: RUN RESOURCE-LIMITED (recorded central run 2026-12-01, kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): harness proof_double_map_is_transactional; double-map transactionality walk exceeds the solver budget (200 s timeout); property NOT established by this run and NOT claimed; rerun on a larger runner to discharge
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: partial (solver aborted or timed out before completing the bounded search; see the per-harness log)
Pruned Paths: n/a (no completed search; environment-limited run)
Unexplored Paths: beyond the declared bounds

Counterexample: none reported within the explored budget; property NOT established and NOT claimed
Minimized Counterexample: n/a

Assumptions: four-table arena; one mapped symbolic page (canonical aligned va, in-window above-pool pa, validated flags); symbolic second pa (in-window, above pool) and flags for the refused attempt
Limitations: bounded model per the assumptions; evidence class E0: registered, run attempted, environment-limited (honest non-claim); property NOT established by the recorded run and NOT claimed

Reproduction Command: cargo kani -p civ-vmm --harness proof_double_map_is_transactional
