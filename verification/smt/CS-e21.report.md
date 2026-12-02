CEP-SMT VERIFICATION REPORT

Target: civ-vfs CS-e21 subject (harness proof_path_parse_fail_closed)
Property: P-CIV-VFS-PATH-PARSE-FAIL-CLOSED: ParsedPath::parse is total (no panic) over bounded symbolic byte slices and accepts exactly the documented grammar: acceptance and the rejection arm both equal the independent reference's classification, the component count stays within the model bound, and the absolute flag equals the leading-separator byte.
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

Assumptions: Up to eight fully symbolic bytes with a symbolic length at or below it; unwind 24; the length-bound grammar arms are covered by the adversarial unit matrix instead.
Limitations: Bounded to the eight-byte symbolic window: PathTooLong, ComponentTooLong, and TooManyComponents, and alphabets outside the modeled grammar constants, are covered by the unit matrix, not the model.

Reproduction Command: cargo kani -p civ-vfs --harness proof_path_parse_fail_closed
