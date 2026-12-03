CEP-SMT VERIFICATION REPORT

Target: civ-vmm proof_cr4_mode_detection_total (registry entry MEM-b16)
Property: P-VMM-CR4-DETECTION: for every symbolic u64 CR4 image, from_cr4 refuses exactly the structurally impossible LA57-set PAE-clear combination with InvalidArgument and otherwise selects the mode from_la57 would, and from_la57 is total over both detection results; no input panics
Profile: CONTROL_FLOW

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

Assumptions: full symbolic u64 CR4 images; bits outside LA57 (bit 12) and PAE (bit 5) pass through uninterpreted; unwind 40
Limitations: bounded model per the assumptions; the register read itself is port scope (kernel core) and is not modeled here; evidence class E0: unverified pending the central run

Reproduction Command: cargo kani -p civ-vmm --harness proof_cr4_mode_detection_total
