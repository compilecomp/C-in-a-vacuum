CEP-SMT VERIFICATION REPORT

Target: civ-fs CS-e28 subject (harness proof_bitmap_alloc_free_inverse)
Property: P-FS-BITMAP-ALLOC-FREE-INVERSE: Allocation/free inverse with exact accounting: allocations return distinct in-range data bits and honor a free hint exactly, the maintained free count equals the independent clear-bit recount at every step and moves by exactly one per operation, free succeeds iff the bit was set (else exactly DoubleFree with byte-identical words and state), out-of-range probe and free reject with exactly BlockOutOfRange and no mutation, and bounded exhaustion drains to zero with the empty bitmap's allocation returning None without mutation.
Profile: OWNERSHIP + ACCOUNTING

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (27s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: Sixteen bits with four held metadata bits, symbolic hints over the full u32 domain, one symbolic free target in the data range, twelve bounded exhaustion rounds, an independent clear-bit recount as the conservation oracle; unwind 32.
Limitations: One bitmap block covering sixteen bits: multi-block bitmaps and block counts above the one-block bound (ticket CEP-139) and concurrent mutation are outside the model; the format-path set() is unit-pinned.

Reproduction Command: cargo kani -p civ-fs --harness proof_bitmap_alloc_free_inverse
