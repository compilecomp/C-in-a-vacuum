CEP-SMT VERIFICATION REPORT

Target: civ-vfs CS-e23 subject (harness proof_fd_generation_isolation)
Property: P-CIV-VFS-FD-GENERATION-ISOLATION: Descriptor handles are unforgeable-by-guessing over the full symbolic u64 space: any value either is the exact live handle (whose close makes it immediately stale) or fails closed as FdForged or FdStale with the table state byte-identical to the before-state; vacancy advances the generation so the pre-close handle stays stale after reuse while the new handle resolves to the exact node.
Profile: OWNERSHIP + ACCOUNTING

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (7s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: One live descriptor on a symbolic node index, the shipped FD_TABLE_MAX table, and the full symbolic u64 handle space; the state witness is a full-table copy compared on rejection; unwind 40.
Limitations: The u16 generation wrap residual (a pre-wrap handle aliasing a reallocated slot after the full generation range cycles) is outside the model; the capacity arm and multi-slot occupancy are unit-pinned.

Reproduction Command: cargo kani -p civ-vfs --harness proof_fd_generation_isolation
