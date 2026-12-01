CEP-SMT VERIFICATION REPORT

Target: civ-vmm proof_entry_codec_roundtrip (registry entry MEM-b01)
Property: P-VMM-CODEC: decode(encode(addr, flags)) is the identity for every validated flag set and in-window address; every raw u64 either decodes to a pair that re-encodes to exactly the input or fails with ReservedFlags; no input panics
Profile: CONTROL_FLOW + BOUNDS

Solver: Kani bounded model checking (recorded run)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central run 2026-12-01, kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): 0 of 173 failed; log verification/evidence/kani/ (central-run-results.tsv)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: beyond the declared bounds

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a

Assumptions: full symbolic u64 space for addresses, raw entries, and flag bits; flags constrained to the validated set with large_page clear; addresses constrained to the 12..=51 encodable window on the encode arm
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-vmm --harness proof_entry_codec_roundtrip
