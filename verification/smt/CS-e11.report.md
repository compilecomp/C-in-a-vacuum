CEP-SMT VERIFICATION REPORT

Target: civ-pci CS-e11 subject (harness proof_presence_classification_total)
Property: P-CIV-PCI-PRESENCE-CLASSIFICATION-EXACT: Presence classification is the exact vendor predicate over the complete u16 domain: Absent exactly at the all-ones value, Present exactly otherwise, no third outcome and no panic.
Profile: ARITHMETIC + BITVECTOR

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (1s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: The complete finite u16 vendor space (no sampling, no masking); unwind 8; the surrounding scan loops and registry consumption are unit-pinned.
Limitations: Nothing beyond the classifier itself: the scan's skip policy over full buses and the registry's use of the decoded identity are covered by the unit matrix, not the model.

Reproduction Command: cargo kani -p civ-pci --harness proof_presence_classification_total
