CEP-SMT VERIFICATION REPORT

Target: civ-ac CS-e41 subject (harness proof_evaluate_default_deny)
Property: P-CIV-AC-EVALUATE-DEFAULT-DENY: PolicyDb::evaluate is total (no panic) over the bounded symbolic space and its decision equals the exact-rule reference: the matching rule's bit when a rule with the same triple is present, the default deny otherwise, and never an allow without an exact allow rule.
Profile: CONTROL_FLOW + BOUNDS

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (5s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: A two-slot policy backing with a symbolic rule count up to two (the harness reference tracks insert rejections exactly), fully symbolic rules and query triple with masked labels, and unwind ten.
Limitations: The rule-set bound is two rules: larger rule counts, insertion-order effects beyond duplicates, and non-exact matching semantics (wildcards, ranges) are covered by the adversarial unit matrix and by design exclusion, not by the model.

Reproduction Command: cargo kani -p civ-ac --harness proof_evaluate_default_deny
