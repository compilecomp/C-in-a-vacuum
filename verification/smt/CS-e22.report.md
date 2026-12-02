CEP-SMT VERIFICATION REPORT

Target: civ-vfs CS-e22 subject (harness proof_resolver_cycle_terminates)
Property: P-CIV-VFS-RESOLVER-TERMINATION: resolve is bounded-terminating with typed outcomes over symbolic cyclic links: either an exact resolution (in-bounds node, exact step count, hops within budget, parent chain ending at the mount root) or one of the five declared walk/trail errors; no panic and no out-of-bounds array read anywhere in the space.
Profile: INVARIANT + BOUNDS

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: RUN RESOURCE-LIMITED (CBMC memory budget exceeded in the 2 vCPU/3 GiB central environment)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: paths explored until the environment budget was exhausted (honest non-claim per CEP-SMT-01 2.3)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: Four nodes with one symbolic child link and one symbolic parent link each (any u32, forged indices included); a fixed three-component absolute path with a parent step; the root mount; the shipped TRAIL_HOP_MAX budget; unwind 56.
Limitations: One child link per node and a four-node array: multi-child first-match order, NotADirectory arms on fixed kinds, and deeper chains are covered by the unit matrix, not the model.

Reproduction Command: cargo kani -p civ-vfs --harness proof_resolver_cycle_terminates
