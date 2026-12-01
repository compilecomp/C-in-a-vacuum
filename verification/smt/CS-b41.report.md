CEP-SMT VERIFICATION REPORT

Target: civ-exn proof_panic_record_total (registry entry CS-b41)
Property: P-EXN-PANIC-RECORD: for_fault returns a record for every (vector, verdict, nested) triple without panicking; the detail token carries exactly the vector in bits 0..7 and the nested flag in bit 16; the page-fault context sets bit 17; machine-check and double-fault vectors map to their reasons; reserved-class vectors map to CorruptState; and non-fatal verdicts fail closed to CorruptState
Profile: CONTROL_FLOW + BITVECTORS

Solver: Kani bounded model checking (recorded run)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded cargo kani run, 2026-12-01 environment: 2 vCPU, 3 GiB): 0 of 152 properties failed (1 unreachable); no counterexample; log verification/evidence/kani/proof_panic_record_total.log
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: beyond the declared bounds

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a

Assumptions: symbolic u8 vector over the full range through the validated constructor (the refusal arm included), all four verdicts by a symbolic 2-bit selector (including the two the policy never produces, covering the recorder's total input domain), both nested values, and one symbolic u32 page-fault error code on the page-fault vector; the reason table is the design.md 17.1 subset (NMI records UnsupportedFeature because the reason set has no NMI member); detail token ABI: bits 0..7 vector, 8..15 verdict discriminant, 16 nested, 17 page-fault present
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-exn --harness proof_panic_record_total
