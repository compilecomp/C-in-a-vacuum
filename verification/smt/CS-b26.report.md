CEP-SMT VERIFICATION REPORT

Target: civ-sync::condvar_signal_seq_monotonic (harness proof_condvar_signal_seq_monotonic)
Property: P-SYNC-CV-SEQ: signal_seq is non-decreasing and advances by exactly one per signal whether or not a waiter is queued, a signal wakes exactly the front waiter, registration never advances the sequence, and at the u64::MAX ceiling signal fails closed with SequenceOverflow and changes nothing
Profile: CONTROL_FLOW + ACCOUNTING

Solver: Kani bounded model checking (recorded run)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central run 2026-12-01, kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): 0 of 390 failed; log verification/evidence/kani/ (central-run-results.tsv)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: Sequences longer than four and waiter backings beyond four slots are outside the model; the lost-wakeup protocol walk is additionally covered by unit test test_condvar_lost_wakeup_sequence; broadcast is covered by the same test and by harness CS-b24's drain

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a (no violating path within the completed bounds)

Assumptions: 4-slot waiter backing; 4 symbolic register/signal operations; symbolic u64 thread ids over the full range; the u64::MAX sequence ceiling reached through the crate-visible signal_seq state witness (2^64 live signals are outside any bound)
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only
Reproduction Command: cargo kani -p civ-sync --harness proof_condvar_signal_seq_monotonic
