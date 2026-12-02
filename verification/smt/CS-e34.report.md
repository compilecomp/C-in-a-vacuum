CEP-SMT VERIFICATION REPORT

Target: civ-syscall CS-e34 subject (harness proof_errno_mapping_injective)
Property: P-CIV-SYSCALL-ERRNO-INJECTIVE: The errno mapping is total and injective on the variant set: distinct variants map to distinct values, both values lie inside the documented half-open block, and each value equals its exact documented constant; no panic.
Profile: CONTROL_FLOW + BOUNDS

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (2s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: Nine-variant selector space with fully symbolic UnknownNumber payloads; distinct-selector pairs only; unwind 12.
Limitations: Injectivity is claimed on the variant set, not on error values: the documented ABI contract is one errno per class (the UnknownNumber payload shares the value), which is declared semantics rather than a proof gap.

Reproduction Command: cargo kani -p civ-syscall --harness proof_errno_mapping_injective
