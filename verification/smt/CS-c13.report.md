CEP-SMT VERIFICATION REPORT

Target: civ-proc::export_handle/import_handle (harness proof_salt_isolates_handles)
Property: P-PROC-SALT: import_b(export_a(raw)) != raw whenever salt_a != salt_b, and same-salt round-trips are exact (threat model TM-3 cross-process guessing; ticket CIV-3 scope)
Profile: CONTROL_FLOW + OWNERSHIP

Solver: Kani bounded model checking (UNVERIFIED: awaiting recorded run)
Solver Version: recorded at proof time in verification/evidence/toolchain.json
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: UNVERIFIED (expected classification on a recorded run: UNSAT per CEP-SMT-01 2.3; UNKNOWN/TIMEOUT/BOUND_EXCEEDED will be reported as failure, never as success)
SAT / UNSAT / UNKNOWN / TIMEOUT /
BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: recorded at proof time by cargo kani
Pruned Paths: input-domain restriction per the assumptions below; pruning preserves all executions relevant to the property
Unexplored Paths: hardware RNG entropy quality (design.md 1.1.26, UNDEFINED at this increment); salts are declared caller-supplied kernel entropy

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a until a SAT result exists

Assumptions: 4-slot table; two created processes with symbolic nonzero salts standing in for kernel entropy; symbolic raw handle over the full u64 space
Limitations: Evidence class: E2 (expected): all modeled paths within bounds satisfy the property. Bounded model per the assumptions; capacities and salt entropy bounded as declared

Reproduction Command: cargo kani -p civ-proc --harness proof_salt_isolates_handles

