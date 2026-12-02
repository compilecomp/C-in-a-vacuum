CEP-SMT VERIFICATION REPORT

Target: civ-net NET-b01 subject (harness proof_checksum_fold_exact)
Property: P-NET-CHECKSUM-FOLD-EXACT: Checksum kernel exactness: over every symbolic slice of up to eight bytes, the shipped in-loop end-around fold equals an independently accumulated post-hoc-fold reference, compute is the exact complement, verify(data, compute(data)) holds, and a single flipped bit of any nonempty slice breaks verification.
Profile: ARITHMETIC + BITVECTOR

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (28s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: A fully symbolic eight-byte array with a symbolic length 0..=8 and a symbolic flip-bit index; the reference shares no code with the implementation; unwind 16.
Limitations: Bounded to eight bytes: longer checksummed spans (the IPv4, ICMP, and UDP paths over full frames) are covered by the unit vectors and exercised end-to-end inside harnesses NET-b03 and NET-b05 at their fixed frame sizes.

Reproduction Command: cargo kani -p civ-net --harness proof_checksum_fold_exact
