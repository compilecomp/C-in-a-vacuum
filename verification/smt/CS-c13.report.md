CEP-SMT VERIFICATION REPORT

Target: civ-proc::export_handle/import_handle (harness proof_salt_isolates_handles)
Property: P-PROC-SALT: import_b(export_a(raw)) != raw whenever salt_a != salt_b, and same-salt round-trips are exact (threat model TM-3 cross-process guessing; ticket CIV-3 scope)
Profile: CONTROL_FLOW + OWNERSHIP

Solver: Kani 0.68.0 bounded model checking (recorded run 2026-12-01)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded cargo kani run, 2026-12-01 environment: 2 vCPU, 4 GiB): UNSAT-class within the declared bounds; no counterexample within the model
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: hardware RNG entropy quality (design.md 1.1.26, UNDEFINED at this increment); salts are declared caller-supplied kernel entropy

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a (no violating path within the completed bounds)

Assumptions: 4-slot table; two created processes with symbolic nonzero salts standing in for kernel entropy; symbolic raw handle over the full u64 space
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-proc --harness proof_salt_isolates_handles

