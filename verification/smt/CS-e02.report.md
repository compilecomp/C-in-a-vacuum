CEP-SMT VERIFICATION REPORT

Target: civ-boot CS-e02 subject (harness proof_segment_load_transactional)
Property: P-CIV-BOOT-SEGMENT-TRANSACTIONAL: load_segments is all-or-nothing over bounded symbolic two-segment geometry: Ok iff the second segment is PT_NULL or on the second page; rejections leave every destination byte at the sentinel; Ok places exactly the per-byte oracle (file copy, zero tail, sentinel elsewhere) with exact entry, top, and count.
Profile: MEMORY_MODEL + BOUNDS

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: RUN RESOURCE-LIMITED (timeout 330s in the 2 vCPU/3 GiB central environment)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: paths explored until the environment budget was exhausted (honest non-claim per CEP-SMT-01 2.3)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: Valid-by-construction header; symbolic offsets/sizes with memory sizes 1..=8; second-segment type and page symbolic; one-page-plus-eight destination at page base; symbolic payload and sentinel; unwind 4300.
Limitations: Two pages and at most eight memory bytes per segment: SegmentNotInBuffer arms (below base, beyond window), multi-page segments, and high-half placements are covered by the unit matrix, not the model.

Reproduction Command: cargo kani -p civ-boot --harness proof_segment_load_transactional
