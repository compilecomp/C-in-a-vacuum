CEP-SMT VERIFICATION REPORT

Target: civ-proc::export_handle/import_handle (harness proof_salt_isolates_handles)
Property: P-PROC-SALT: import_b(export_a(raw)) != raw whenever salt_a != salt_b, and same-salt round-trips are exact (threat model TM-3 cross-process guessing; ticket CIV-3 scope)
Profile: CONTROL_FLOW + OWNERSHIP

Solver: Kani 0.68.0 bounded model checking (recorded run 2026-12-01)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0; logs in verification/evidence/kani/
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded run 2026-12-01, environment 2 vCPU/4 GiB): no counterexample within the declared bounds; UNSAT-class per CEP-SMT-01 2.3
SAT / UNSAT / UNKNOWN / TIMEOUT /
BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all modeled paths within the declared bounds (recorded run; see verification/evidence/kani/)
Pruned Paths: input-domain restriction per the assumptions below; pruning preserves all executions relevant to the property
Unexplored Paths: hardware RNG entropy quality (design.md 1.1.26, UNDEFINED at this increment); salts are declared caller-supplied kernel entropy

Counterexample: none; the recorded run found no counterexample within the declared bounds
Minimized Counterexample: n/a (no SAT result)

Assumptions: 4-slot table; two created processes with symbolic nonzero salts standing in for kernel entropy; symbolic raw handle over the full u64 space
Limitations: Evidence class: E2 (recorded run): all modeled paths within bounds satisfy the property. Bounded model per the assumptions; capacities and salt entropy bounded as declared

Reproduction Command: cargo kani -p civ-proc --harness proof_salt_isolates_handles

