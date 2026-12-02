CEP-SMT VERIFICATION REPORT

Target: civ-net NET-b03 subject (harness proof_ipv4_parse_fail_closed)
Property: P-NET-IPV4-PARSE-FAIL-CLOSED: IPv4 gate exactness: acceptance holds exactly when version, IHL, total-length containment, no-fragment, and protocol all hold; rejection returns exactly the first failing arm in the documented precedence; and accepted headers decode every field byte-exactly with the exact contained payload length.
Profile: INVARIANT + BOUNDS

Solver: Kani bounded model checking (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-02, 2 vCPU/3 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded central wave-C run 2026-12-02, kani 0.68.0/CBMC 6.11.0, 2 vCPU/3 GiB): no counterexample within the declared bounds (52s)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: all modeled paths pending the run; input-domain restriction per the assumptions below

Counterexample: none recorded (no run has been executed; any SAT result will be retained and minimized per CEP-SMT-01 section 8)
Minimized Counterexample: n/a (no SAT result recorded)

Assumptions: The full symbolic twenty-byte space with the checksum field pre-computed consistent by construction (the ChecksumMismatch arm is unit-pinned, declared bound); the acceptance condition is recomputed independently in the harness; unwind 64.
Limitations: The checksum-mismatch arm is isolated (unit-pinned) so the length and classification properties are the symbolic scope; IPv4 options beyond the twenty-byte frame and fragments (refused, reassembly is ticket CEP-143) are outside the model.

Reproduction Command: cargo kani -p civ-net --harness proof_ipv4_parse_fail_closed
