CEP-SMT VERIFICATION REPORT

Target: civ-vmm proof_mode_canonical_dispatch_total (registry entry MEM-b14)
Property: P-VMM-MODE-DISPATCH: for every symbolic u64 and both modes selected by a symbolic detection result, the per-mode canonicality dispatch equals the mode's width rule and the typed-error accessor names the mode's own refusal class (NonCanonical57 for Five, NonCanonical for Four); no input panics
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

Assumptions: full symbolic u64 addresses; both modes selected by a symbolic boolean through from_la57; unwind 40
Limitations: bounded model per the assumptions; the dispatch and the width rules share no code path in the harness oracle beyond the same predicates the kernel ships (the property is dispatch agreement, not predicate re-derivation, which MEM-b13 covers); evidence class E0: unverified pending the central run

Reproduction Command: cargo kani -p civ-vmm --harness proof_mode_canonical_dispatch_total
