CEP-SMT VERIFICATION REPORT

Target: civ-klog::codec (harness proof_codec_round_trip_fail_closed)
Property: P-KLOG-CODEC: decode(encode(record)) is the identity for every record with valid discriminants; decode of any 40 bytes never panics and classifies exactly (Ok implies known level, known facility, and zero reserved bytes; InvalidLevel, InvalidFacility, and ReservedNonZero imply their byte conditions; no other error class is reachable)
Profile: CONTROL_FLOW + BOUNDS

Solver: Kani 0.68.0 bounded model checking (recorded run 2026-12-01)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded cargo kani run 2026-12-01, kani-verifier 0.68.0 / CBMC 6.11.0: all checks SUCCESS within the declared bounds, 0 failed, no counterexample; log in verification/evidence/kani/proof_codec_round_trip_fail_closed.log); verification time 2.7 s
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: the wrong-length arm (the harness frame is exactly RECORD_BYTES; covered by unit test CS-c102 over three wrong lengths)

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a (no violating path within the completed bounds)

Assumptions: symbolic u8 level and facility codes over the full range with both closed-set constraints; symbolic u64 sequence, timestamp token, arg0, arg1 and u16 message id; 40 fully symbolic frame bytes; frame length fixed at RECORD_BYTES
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-klog --harness proof_codec_round_trip_fail_closed
