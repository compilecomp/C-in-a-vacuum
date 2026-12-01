CEP-SMT VERIFICATION REPORT

Target: civ-vmm proof_arena_accounting_invariant (registry entry MEM-b06)
Property: P-VMM-ACCOUNTING: across the map/map/unmap/unmap sequence, allocated plus free equals the table total after every operation, the unmaps return the exact mappings, the accounting returns to baseline, and the FIFO drain carries both events in enqueue order
Profile: OWNERSHIP + ACCOUNTING

Solver: Kani bounded model checking (recorded run attempt; environment-limited)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: RUN RESOURCE-LIMITED (recorded central run 2026-12-01, kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): harness proof_arena_accounting_invariant; arena accounting walk exceeds the solver budget (200 s timeout); property NOT established by this run and NOT claimed; rerun on a larger runner to discharge
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: partial (solver aborted or timed out before completing the bounded search; see the per-harness log)
Pruned Paths: n/a (no completed search; environment-limited run)
Unexplored Paths: beyond the declared bounds

Counterexample: none reported within the explored budget; property NOT established and NOT claimed
Minimized Counterexample: n/a

Assumptions: four-table arena; two symbolic 4 KiB pages sharing one PT (bits 21..=47 equal) and differing in PT index; in-window above-pool pas; validated flags; unwind 2100 covers the release and occupancy loops
Limitations: bounded model per the assumptions; evidence class E0: registered, run attempted, environment-limited (honest non-claim); property NOT established by the recorded run and NOT claimed

Reproduction Command: cargo kani -p civ-vmm --harness proof_arena_accounting_invariant
