CEP-SMT VERIFICATION REPORT

Target: civ-vmm proof_la57_canonical_partition_exact (registry entry MEM-b13)
Property: P-VMM-LA57-PARTITION: over every symbolic u64, the 57-bit canonicality classification equals an independent bit-by-bit reference (bits 57..=63 all equal bit 56), no input panics, and every 48-bit canonical address is also 57-bit canonical (the mode partition: the 5-level accepted set contains the 4-level set, and the difference is exactly the PML5 index range)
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

Assumptions: full symbolic u64 address space; the independent reference loop over the 7 sign-extension bit positions is covered by unwind 40
Limitations: bounded model per the assumptions; the partition property is one-directional by design (48-bit canonicality implies 57-bit, not the converse); evidence class E0: unverified pending the central run

Reproduction Command: cargo kani -p civ-vmm --harness proof_la57_canonical_partition_exact
