CEP-SMT VERIFICATION REPORT

Target: civ-sync::mutex_owner_exclusivity (harness proof_mutex_owner_exclusivity)
Property: P-SYNC-MUTEX-OWNER: from Unlocked, lock(a) succeeds; lock(b != a) fails with MutexHeld and the complete MutexState unchanged; lock(a) recurses to depth two; unlock by any id other than the recorded owner fails with NotOwner and the state unchanged; the owner's unlock succeeds and leaves the mutex released or still owned by the same owner
Profile: OWNERSHIP

Solver: Kani bounded model checking (recorded run)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central run 2026-12-01, kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): 0 of 248 failed; log verification/evidence/kani/ (central-run-results.tsv)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: Sequences mixing lock/unlock interleavings beyond the straight line are covered by the transactionality unit matrix (test_transactionality_matrix); the LOCK CMPXCHG/XCHG realization and its memory ordering are the kernel port scope (ticket CEP-97)

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a (no violating path within the completed bounds)

Assumptions: symbolic owners a, b, and unlocker over the full u64 range; straight-line sequence from Unlocked
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only
Reproduction Command: cargo kani -p civ-sync --harness proof_mutex_owner_exclusivity
