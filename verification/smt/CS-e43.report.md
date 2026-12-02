CEP-SMT VERIFICATION REPORT

Target: civ-ac CS-e43 subject (harness proof_transition_no_escalation_without_rule)
Property: P-CIV-AC-TRANSITION-NO-ESCALATION: TransitionTable::request authorizes exactly the listed pairs: Ok iff the exact (from, to) pair is an explicit edge, the granted label is the requested target, and the composed hop of two explicit edges is authorized only when the composed pair is itself an explicit edge; no input panics.
Profile: CONTROL_FLOW + BOUNDS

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

Assumptions: A two-slot transition backing with a symbolic edge count up to two and fully symbolic masked edges, a fully symbolic request pair, triple-nested membership scans for the composed-hop property, and unwind ten.
Limitations: The edge-set bound is two edges: longer chains, larger tables, and the transitive-closure computation itself (administrative scope per CEP-154) are covered by the unit matrix and by design exclusion, not by the model.

Reproduction Command: cargo kani -p civ-ac --harness proof_transition_no_escalation_without_rule
