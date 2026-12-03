CEP-SMT VERIFICATION REPORT

Target: civ-vmm proof_split_leaf_2m_neutral (registry entry MEM-b17)
Property: P-VMM-SPLIT-2M-NEUTRAL: splitting a symbolic 2 MiB leaf preserves the cumulative translation and permissions (the covering queries at the base, first, middle, and last children equal an independent stride oracle pa + i * 4 KiB with the leaf's flags and the PS placement moved to the page-table level), the arena accounting gains exactly one fresh table, and exactly one Split event naming the leaf's base is pending in FIFO order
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

Assumptions: four-table arena (2048 backing words); symbolic canonical 2 MiB-aligned va, in-window above-pool 2 MiB-aligned pa, validated flags (generator in proofs.rs); unwind 2100 covers the arena-construction pass and the 512-entry fill loop; the stride oracle is computed in the harness and shares no code with the split engine
Limitations: bounded model per the assumptions; single split, one region; unbounded operation sequences and arenas beyond four tables are not claimed; evidence class E0: unverified pending the central run

Reproduction Command: cargo kani -p civ-vmm --harness proof_split_leaf_2m_neutral
