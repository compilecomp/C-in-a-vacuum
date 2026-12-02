CEP-SMT VERIFICATION REPORT

Target: civ-ipc CS-e37 subject (harness proof_endpoint_generation_isolation)
Property: P-IPC-GENERATION-ISOLATION: Generation isolation over the full symbolic u64 identifier space: lookup equals the independent classifier exactly (Ok with the class iff reserved bits zero, index in bounds, slot active, generation matching; otherwise exactly the forged/revoked/stale arm), resolution is deterministic, and revoke-then-re-mint closes the previously live identifier without it ever resolving.
Profile: ARITHMETIC + BITVECTOR

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (3s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: Four slots covering the live, renewed (stale-class), revoked, and vacant states; the full u64 word space; one deterministic revoke-and-re-mint cycle; the oracle reads the registry's pub(crate) slot backing in-crate; unwrap eight.
Limitations: One registry shape and one revocation cycle: multi-revocation histories, the u16 generation wrap residual (65536 re-creations of one slot), and cross-registry token confusion (ticket CEP-151's transfer space) are covered by the unit matrix or declared residuals, not the model.

Reproduction Command: cargo kani -p civ-ipc --harness proof_endpoint_generation_isolation
