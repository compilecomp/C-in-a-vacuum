CEP-SMT VERIFICATION REPORT

Target: civ-vmm proof_walk_geometry_both_modes (registry entry MEM-b15)
Property: P-VMM-WALK-GEOMETRY: for every symbolic u64 and both modes, the walk geometry is exact against an independent expected-shift table (PML5, PML4, PDPT, PD, PT positions per mode), the slot extraction at every depth is bounded below the table size, the leaf-capable levels are exactly the PDPT and PD depths, the index count is four or five, and out-of-range depths clamp to the deepest shift; no input panics
Profile: BOUNDS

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

Assumptions: full symbolic u64 addresses; both modes selected by a symbolic boolean; the five-depth geometry loop is covered by unwind 40; the independent expected tables are the architectural positions named in addr.rs
Limitations: bounded model per the assumptions; geometry only (no arena state, no hierarchy); evidence class E0: unverified pending the central run

Reproduction Command: cargo kani -p civ-vmm --harness proof_walk_geometry_both_modes
