CEP-SMT VERIFICATION REPORT

Target: civ-klog::rate::RateLimiter (harness proof_rate_limit_drop_only_at_limit)
Property: P-KLOG-RATE: a DropByRateLimit verdict occurs only when the tracked window count is exactly RATE_LIMIT_PER_WINDOW and never below it; an Allow either opens a new window (window_start = tick, count = 1) or increments the count by exactly one inside the window with the count bounded; a drop mutates only the drop counter (window accounting byte-identical, counter +1); an untracked key becomes tracked on allow; no error class reachable within the bound; no panic
Profile: ACCOUNTING + BOUNDS

Solver: Kani 0.68.0 bounded model checking (recorded run 2026-12-01)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded cargo kani run 2026-12-01, kani-verifier 0.68.0 / CBMC 6.11.0: all checks SUCCESS within the declared bounds, 0 failed, no counterexample; log in verification/evidence/kani/proof_rate_limit_drop_only_at_limit.log; the drop arm is reachable within the bound, previously it was not at a 6-decision bound); verification time 9.7 s
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: the TickRegression arm (covered by unit test CS-c106) and the RateTableFull arm (covered by unit test CS-c107); multi-key interleavings beyond one tracked key

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a (no violating path within the completed bounds)

Assumptions: 6 nondeterministic permit decisions on one fixed (Kernel, MSG_RATE_LIMIT_DROP) key; symbolic u64 window ticks assumed non-decreasing against the tracked window start; RATE_TABLE_SLOTS = 8, RATE_LIMIT_PER_WINDOW = 8, RATE_WINDOW_TICKS = 1000
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-klog --harness proof_rate_limit_drop_only_at_limit
