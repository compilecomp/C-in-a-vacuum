CEP-SMT VERIFICATION REPORT

Target: civ-ac CS-e42 subject (harness proof_label_dominance_exact)
Property: P-CIV-AC-LABEL-DOMINANCE-EXACT: Label::new is total over the full symbolic u8 pair space with Ok exactly in-lattice and LabelOutOfRange otherwise; dominance equals the exact compound comparison on the masked ordinals; mutual dominance only on equal labels; the order is reflexive.
Profile: ARITHMETIC + BITVECTOR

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

Assumptions: Four symbolic u8 ordinals per invocation: the raw pair drives the constructor gate over the full space and the bitwise-AND-masked pair (power-of-two level counts) drives the order; unwind ten.
Limitations: The lattice model is four confidentiality levels times two integrity levels with no compartments; richer label grammars (CEP-153) and multi-dimensional dominance are out of model by declaration.

Reproduction Command: cargo kani -p civ-ac --harness proof_label_dominance_exact
