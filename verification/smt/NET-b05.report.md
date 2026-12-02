CEP-SMT VERIFICATION REPORT

Target: civ-net NET-b05 subject (harness proof_icmp_echo_transform_exact)
Property: P-NET-ICMP-ECHO-TRANSFORM-EXACT: Echo transform exactness: the emitted request parses on both layers with the exact identifier, sequence, and payload; the built reply re-parses on both layers with the addresses swapped exactly, the reply type and code, the preserved identifier, sequence, and payload, and both the message and header folds equal all-ones (both checksums verify).
Profile: OWNERSHIP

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

Assumptions: Symbolic identifier, sequence, eight-byte payload, and addresses over fixed well-formed request shapes (composed option-free header, fixed identification and TTL); unwind 64.
Limitations: Eight-byte payloads and well-formed request shapes: non-echo types, nonzero codes, truncation, and the rate-limiting policy over replies are unit-pinned or ticket CEP-145's scope; TTL policy belongs to the forwarding layer (tickets CEP-143 and CEP-144).

Reproduction Command: cargo kani -p civ-net --harness proof_icmp_echo_transform_exact
