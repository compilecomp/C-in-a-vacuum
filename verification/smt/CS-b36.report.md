CEP-SMT VERIFICATION REPORT

Target: civ-intr DeferredQueue through IrqTable raise/drain (harness proof_deferred_drain_fifo)
Property: P-INTR-DEFERRED-FIFO: deferred raises enqueue in order; the capacity exhaustion refuses the whole raise with DeferredFull and leaves the accounting and the ring byte-identical; the drain returns exactly the enqueued items in FIFO order with their identifiers and work tokens; single delivery (the ring is empty after the drain) (design.md 3.6 deferred interrupt work)
Profile: CONTROL_FLOW + BOUNDS

Solver: Kani 0.68.0 bounded model checking (recorded run 2026-12-01)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded cargo kani run, 2026-12-01 environment: 2 vCPU, 4 GiB): UNSAT-class within the declared bounds; no counterexample within the model (1027 checks, 0 failed)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: ring capacities above two and partial-drain interleavings; covered by the unit matrix test_deferred_work_ring (four-slot ring, partial and full drains) within the declared bound

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a (no violating path within the completed bounds)

Assumptions: two deferred ring slots, one deferred line, two enqueued raises with symbolic work tokens, one refused raise, one full drain; exercised through the table's raise and drain_deferred paths
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-intr --harness proof_deferred_drain_fifo
