CEP-SMT VERIFICATION REPORT

Target: civ-exn proof_policy_total_deterministic (registry entry CS-b39)
Property: P-EXN-POLICY-TOTAL: decide returns exactly one verdict from the closed set for every (vector, mode, nested) triple; a repeated call returns the same verdict; kernel-mode faults, nested faults, and non-deliverable classes never return DeliverToUser; no input returns ContainedRetry; the constructor refuses exactly the out-of-range vectors with VectorOutOfRange; and the decoded page-fault bits never change the verdict; no panic anywhere
Profile: CONTROL_FLOW

Solver: Kani bounded model checking (recorded run)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded cargo kani run, 2026-12-01 environment: 2 vCPU, 3 GiB): 0 of 87 properties failed (1 unreachable); no counterexample; log verification/evidence/kani/proof_policy_total_deterministic.log
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: beyond the declared bounds

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a

Assumptions: symbolic u8 vector over the full range through the validated public constructor (the VectorOutOfRange refusal arm included), both Mode values, both nested values, and one symbolic u32 page-fault error code on the page-fault vector; class derived from the vector inside decide; page-fault bits are payload and never verdict inputs; NMI and machine check fatal by the UNDEFINED NMI subsystem; ContainedRetry declared-empty per design.md 17.3
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-exn --harness proof_policy_total_deterministic
