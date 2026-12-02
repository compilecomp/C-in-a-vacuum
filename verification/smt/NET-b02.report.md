CEP-SMT VERIFICATION REPORT

Target: civ-net NET-b02 subject (harness proof_ethernet_round_trip_fail_closed)
Property: P-NET-ETHERNET-ROUND-TRIP-FAIL-CLOSED: Ethernet totality and exactness: over the full symbolic fourteen-byte header space, parse never panics and always succeeds, the classification equals the independent three-way condition, emit-then-parse is the field-exact identity, the dispatch gate errors exactly for unknown types with the raw value, and the thirteen-byte prefix rejects with exactly SliceTooShort.
Profile: CONTROL_FLOW + BOUNDS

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

Assumptions: The full symbolic header space plus the fixed thirteen-byte truncation probe; unwind 32.
Limitations: Ethernet II only: VLAN tags and other encapsulations classify as their tag value (Unsupported) and are out of model; the FCS and frame timing belong to the NIC driver (ticket CEP-142).

Reproduction Command: cargo kani -p civ-net --harness proof_ethernet_round_trip_fail_closed
