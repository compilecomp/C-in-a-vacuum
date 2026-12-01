CEP-SMT VERIFICATION REPORT

Target: civ-exn proof_classification_total (registry entry CS-b37)
Property: P-EXN-CLASSIFY-TOTAL: classify returns Ok(class) for every vector below VECTOR_BOUND with class in the closed set, returns Err(VectorOutOfRange) for every vector at or above VECTOR_BOUND and for no other input, and returns the same result on a repeated call; no panic anywhere in the full u8 space
Profile: CONTROL_FLOW + BOUNDS

Solver: Kani bounded model checking (recorded run)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded cargo kani run, 2026-12-01 environment: 2 vCPU, 3 GiB): 0 of 88 properties failed (1 unreachable); no counterexample; log verification/evidence/kani/proof_classification_total.log
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: beyond the declared bounds

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a

Assumptions: one symbolic u8 vector over the full 0..=255 range (the fail-closed arm included); single classify call, no operation sequences; vector set and fault/trap/abort/interrupt/reserved classes per Intel 64 and IA-32 Architectures Software Developer's Manual, Volume 3, Chapter 6, 'Interrupts and Exceptions' (machine check per Volume 3, Chapter 15, 'Machine-Check Architecture'); debug (vector 1) modeled Trap over its fault-or-trap architectural range
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-exn --harness proof_classification_total
