CEP-SMT VERIFICATION REPORT

Target: civ-vmm proof_split_leaf_1g_neutral (registry entry MEM-b18)
Property: P-VMM-SPLIT-1G-NEUTRAL: splitting a symbolic 1 GiB leaf preserves the cumulative translation and permissions (the covering queries at the base, first, middle, and last 2 MiB boundaries equal an independent 2 MiB stride oracle pa + i * 2 MiB with the leaf's flags and the PS bit kept set at the page-directory level), the arena accounting gains exactly one fresh table, and exactly one Split event naming the leaf's base is pending in FIFO order
Profile: TRANSACTIONALITY + ACCOUNTING

Solver: Kani bounded model checking (central run pending)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: UNVERIFIED (registered; pending the central run)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all modeled paths pending the run
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: four-table arena (2048 backing words; a first 1 GiB map allocates one intermediate in 4-level mode, so the split's child fits); symbolic canonical 1 GiB-aligned va, in-window above-pool 1 GiB-aligned pa, validated flags; unwind 2100 covers the fill loop; the oracle is computed independently in the harness
Limitations: bounded model per the assumptions; single split, one region, 4-level construction (the 5-level geometry is pinned by MEM-b15 and the walk matrices); evidence class E0: unverified pending the central run

Reproduction Command: cargo kani -p civ-vmm --harness proof_split_leaf_1g_neutral
