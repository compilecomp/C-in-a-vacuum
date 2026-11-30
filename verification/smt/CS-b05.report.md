CEP-SMT VERIFICATION REPORT

Target: civ-capability::revoke_subtree (harness proof_cascade_closes_descendants)
Property: P-CS-CASCADE: after revoke_subtree(root) succeeds, every subtree member fails closed, exactly the subtree is revoked, and reuse cannot revive any member (ticket CIV-5)
Profile: OWNERSHIP + CONTROL_FLOW

Solver: Kani 0.68.0 bounded model checking (recorded run 2026-12-01)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0; logs in verification/evidence/kani/
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded run 2026-12-01, environment 2 vCPU/4 GiB): no counterexample within the declared bounds; UNSAT-class per CEP-SMT-01 2.3
SAT / UNSAT / UNKNOWN / TIMEOUT /
BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all modeled paths within the declared bounds (recorded run; see verification/evidence/kani/)
Pruned Paths: input-domain restriction per the assumptions below; pruning preserves all executions relevant to the property
Unexplored Paths: deeper derivation trees and partial-rights chains beyond the declared bound; covered by the adversarial unit matrix

Counterexample: none; the recorded run found no counterexample within the declared bounds
Minimized Counterexample: n/a (no SAT result)

Assumptions: 4-slot table; three-level derivation chain with full rights; capacity-sized worklist; symbolic root object
Limitations: Evidence class: E2 (recorded run): all modeled paths within bounds satisfy the property. Bounded model per the assumptions; capacities and operation counts bounded as declared

Reproduction Command: cargo kani -p civ-capability --harness proof_cascade_closes_descendants

