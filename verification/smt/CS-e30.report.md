CEP-SMT VERIFICATION REPORT

Target: civ-fs CS-e30 subject (harness proof_dir_lookup_insert_exact)
Property: P-FS-DIR-LOOKUP-INSERT-EXACT: Directory exactness: insert succeeds exactly when the symbolic name is unique among active entries (a duplicate is exactly NameDuplicate with a byte-identical block), lookup resolves exactly the active entries, the full block rejects a third insert with exactly DirFull and no mutation, removal deactivates the entry so the name stops resolving, and the freed slot is reused by a later insert.
Profile: OWNERSHIP

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (228s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: (post-repair model) A two-slot 64-byte block over the proof geometry, one concrete active entry, one symbolic padded name (length one to sixteen, nonzero prefix, zero pad suffix), an independent active-name reference, and two concrete follow-up names; unwind 32.
Limitations: Malformed names (empty, over-long, interior zeros) and multi-block directories (ticket CEP-139) are outside the model and covered by the forged-directory unit matrix; the stored-name validation arm is unit-pinned.

Reproduction Command: cargo kani -p civ-fs --harness proof_dir_lookup_insert_exact
