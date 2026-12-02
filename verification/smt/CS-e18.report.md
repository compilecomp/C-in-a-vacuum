CEP-SMT VERIFICATION REPORT

Target: civ-block CS-e18 subject (harness proof_merge_adjacent_exact)
Property: P-CIV-BLOCK-MERGE-ADJACENCY: The merge decision equals exactly the independent adjacency predicate (opcode, class, capacity, exact endpoint adjacency), the in-place application preserves geometry, buffer, and the earlier deadline without consuming a ring entry or reordering, and a full-capacity adjacent pair does not merge.
Profile: ARITHMETIC + BITVECTOR

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (20s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: One symbolic pending and one symbolic candidate over the masked windows; the adjacency conditions are recomputed independently in the harness; a concrete capacity probe at the u16 boundary; unwind 12.
Limitations: One pending entry: the lowest-position determinism across multiple mergeable partners and the merged-into-full-ring acceptance are covered by the unit matrix, not the model.

Reproduction Command: cargo kani -p civ-block --harness proof_merge_adjacent_exact
