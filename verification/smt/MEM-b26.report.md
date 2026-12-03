CEP-SMT VERIFICATION REPORT

Target: civ-vmm proof_device_pool_exclusion (registry entry MEM-b26)
Property: P-MEM-DEVICE-POOL-EXCLUSION: every symbolic physical address below the pool limit is refused as a device target with the typed PaInPool error and nothing is mutated (page-table frames can never become device translation targets)
Profile: BOUNDS + CONTROL_FLOW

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

Assumptions: four-table arena (pool limit 0x4000); symbolic canonical aligned iova; symbolic pa strictly below the pool limit; unwind 2100
Limitations: bounded model per the assumptions; evidence class E0: unverified pending the central run

Reproduction Command: cargo kani -p civ-vmm --harness proof_device_pool_exclusion
