CEP-SMT VERIFICATION REPORT

Target: civ-rng proof_derive_salt_determinism (registry entry CS-b30)
Property: P-RNG-DOMAIN-SEP: derive_salt is deterministic over equal material and exactly domain-separated: distinct domains with the same seed never produce equal results (accepted salts differ; refusals differ); no panic
Profile: CONTROL_FLOW + ARITHMETIC

Solver: Kani bounded model checking (recorded run attempt; environment-limited)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: RUN RESOURCE-LIMITED (recorded central run 2026-12-01, kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): harness proof_derive_salt_determinism; seed-length fold over symbolic words exceeds the 200 s solver budget; property NOT established by this run and NOT claimed; rerun on a larger runner to discharge; log verification/evidence/kani/proof_derive_salt_determinism.log
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: partial (solver aborted or timed out before completing the bounded search; see the per-harness log)
Pruned Paths: n/a (no completed search; environment-limited run)
Unexplored Paths: beyond the declared bounds

Counterexample: none reported within the explored budget; property NOT established and NOT claimed
Minimized Counterexample: n/a

Assumptions: bounded seed length <= 2 words (symbolic length switch) over the full u64 word and domain spaces; no kani::assume
Limitations: bounded model per the assumptions; evidence class E0: registered, run attempted, environment-limited (honest non-claim); property NOT established by the recorded run and NOT claimed

Reproduction Command: cargo kani -p civ-rng --harness proof_derive_salt_determinism
