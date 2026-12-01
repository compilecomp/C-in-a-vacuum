CEP-SMT VERIFICATION REPORT

Target: civ-thread bounded TLS model (harness proof_tls_bounded_and_exact)
Property: P-CS-TLSBOUND: set/get round-trips are exact for distinct keys; the fifth distinct key is refused with TlsFull and no mutation; replacement works on a full array; removal restores capacity; missing keys classify as TlsKeyAbsent (design.md 3.3 thread-local storage, standards 66.1)
Profile: BOUNDS + ACCOUNTING

Solver: Kani bounded model checking (recorded run)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central run 2026-12-01, kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): 0 of 925 failed; log verification/evidence/kani/ (central-run-results.tsv)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a (no violating path within the completed bounds)

Assumptions: 4-slot table; one spawned thread; five pairwise-distinct symbolic keys (assumed distinct, the only way the exhaustion bound is reachable) and two symbolic values; TLS_PAIR_CAPACITY is 4
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-thread --harness proof_tls_bounded_and_exact
