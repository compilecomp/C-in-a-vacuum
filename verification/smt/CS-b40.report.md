CEP-SMT VERIFICATION REPORT

Target: civ-exn proof_counters_bounded (registry entry CS-b40)
Property: P-EXN-COUNTER-BOUND: the count never exceeds EXCEPTION_LIMIT; exactly 16 records succeed and the 17th refuses with TooManyFaults; the refusal leaves the count unchanged (transactional); reset frees the slot and reads zero; the first record after reset succeeds at count one; no panic and no arithmetic overflow anywhere in the bounded space
Profile: BOUNDS + ACCOUNTING

Solver: Kani bounded model checking (recorded run)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded cargo kani run, 2026-12-01 environment: 2 vCPU, 3 GiB): 0 of 338 properties failed (3 unreachable); no counterexample; log verification/evidence/kani/proof_counters_bounded.log
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: beyond the declared bounds

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a

Assumptions: 2-slot caller-provided backing; one symbolic u64 token over the full range (zero, one, and the maximum included: any token is accepted, opaque); the drive loop performs exactly EXCEPTION_LIMIT (16) plus one record calls, one further refusal probe, one reset, and one post-reset record; the guarded increment is the only arithmetic in the registry
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-exn --harness proof_counters_bounded
