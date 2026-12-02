CEP-SMT VERIFICATION REPORT

Target: civ-boot CS-e03 subject (harness proof_relocation_batch_transactional)
Property: P-CIV-BOOT-RELOCATION-TRANSACTIONAL: apply_relocations is all-or-nothing with an exact wrapping oracle over bounded symbolic batches: Ok iff both targets are aligned, inside the segment, and inside the destination; rejections leave the destination byte-identical to the post-load snapshot; Ok writes exactly delta.wrapping_add(addend) little-endian per slot with later entries winning in order.
Profile: ARITHMETIC + BITVECTOR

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

Assumptions: One segment of memory size 8 or 16 at the page base; two entries with targets from the five-value menu; fully symbolic addends, delta, sentinel; sixteen-byte destination; unwind 128.
Limitations: Two-entry batches and five target values: larger batches, overlapping-slot subtleties beyond the modeled order, and multi-segment images are covered by the unit matrix, not the model.

Reproduction Command: cargo kani -p civ-boot --harness proof_relocation_batch_transactional
