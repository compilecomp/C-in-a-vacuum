CEP-SMT VERIFICATION REPORT

Target: civ-vmm proof_map_unmap_inverse (registry entry MEM-b03)
Property: P-VMM-MAPINVERSE: map_4k then unmap_4k returns the exact (pa, flags), query answers absent, the arena accounting returns to the pre-mapping baseline with allocated plus free equal to the total, and exactly one Unmapped event naming the va is drained in FIFO order with the generation advancing once
Profile: OWNERSHIP + ACCOUNTING

Solver: Kani bounded model checking (recorded run attempt; environment-limited)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: RUN RESOURCE-LIMITED (recorded central run 2026-12-01, kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): harness proof_map_unmap_inverse; map/unmap walk over the symbolic arena exceeds the solver budget (250 s timeout); property NOT established by this run and NOT claimed; rerun on a larger runner to discharge
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: partial (solver aborted or timed out before completing the bounded search; see the per-harness log)
Pruned Paths: n/a (no completed search; environment-limited run)
Unexplored Paths: beyond the declared bounds

Counterexample: none reported within the explored budget; property NOT established and NOT claimed
Minimized Counterexample: n/a

Assumptions: four-table arena (2048 backing words) covering the deepest 4 KiB walk; one symbolic page: canonical 4 KiB-aligned va, in-window pa at or above the pool limit, validated flags; unwind 2100 covers the arena-construction zeroing pass and the 512-entry release and occupancy loops
Limitations: bounded model per the assumptions; evidence class E0: registered, run attempted, environment-limited (honest non-claim); property NOT established by the recorded run and NOT claimed

Reproduction Command: cargo kani -p civ-vmm --harness proof_map_unmap_inverse
