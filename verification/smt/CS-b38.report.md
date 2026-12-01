CEP-SMT VERIFICATION REPORT

Target: civ-exn proof_page_fault_round_trip (registry entry CS-b38)
Property: P-EXN-PF-CODEC: for every u32 code: encode(decode(code)) == code & MODELED_MASK; unknown_bits(code) == code & !MODELED_MASK; every decoded boolean equals its modeled bit; and every one of the 32 modeled patterns round-trips exactly; no panic anywhere in the full u32 space
Profile: BITVECTORS

Solver: Kani bounded model checking (recorded run)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded cargo kani run, 2026-12-01 environment: 2 vCPU, 3 GiB): 0 of 69 properties failed (1 unreachable); no counterexample; log verification/evidence/kani/proof_page_fault_round_trip.log
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: beyond the declared bounds

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a

Assumptions: one symbolic u32 error code over the full range plus one symbolic pattern constrained to MODELED_MASK; modeled bits 0..4 (P, W/R, U/S, RSVD, I/D) per Intel 64 and IA-32 Architectures Software Developer's Manual, Volume 3, Chapter 6, 'Interrupts and Exceptions'; bits 5..31 model-unknown and masked (ticket CEP-115), so the round-trip property is stated modulo MODELED_MASK
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-exn --harness proof_page_fault_round_trip
