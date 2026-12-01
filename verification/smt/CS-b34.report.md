CEP-SMT VERIFICATION REPORT

Target: civ-intr IrqTable identifier resolution (harness proof_line_id_fail_closed)
Property: P-INTR-LINEID-FAIL-CLOSED: any u64 line identifier either resolves to exactly one of the live identifiers or fails closed with LineIdInvalid, LineIdEmpty, or StaleLineId; the retired identifier never resolves through any operation after unregister; the slot-reuse successor is a distinct raw identifier on the same slot (design.md 3.6 line release)
Profile: CONTROL_FLOW + OWNERSHIP

Solver: Kani 0.68.0 bounded model checking (recorded run 2026-12-01)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded cargo kani run, 2026-12-01 environment: 2 vCPU, 4 GiB): UNSAT-class within the declared bounds; no counterexample within the model (1002 checks, 0 failed)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: the u32 generation wrap residual: 2^32 unregisters of one slot wrap the generation to zero and can alias a pre-wrap generation-zero identifier; declared in the crate docs, excluded from the bound (one unregister modeled)

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a (no violating path within the completed bounds)

Assumptions: two line slots, two deferred ring slots, two registrations, one unregister, one successor registration; forged symbolic identifier over the full u64 space; concrete nonzero token and mask
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-intr --harness proof_line_id_fail_closed
