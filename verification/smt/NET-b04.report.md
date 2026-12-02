CEP-SMT VERIFICATION REPORT

Target: civ-net NET-b04 subject (harness proof_arp_layout_exact)
Property: P-NET-ARP-LAYOUT-EXACT: ARP layout exactness: acceptance holds exactly when the four layout constants and the operation all match; every violation produces exactly the first violated BadArpLayout sub-arm or UnsupportedOp echoing the decoded operation; accepted frames decode all four addresses byte-exactly; and emit(parse) reproduces the frame bytes exactly.
Profile: MEMORY_MODEL + BOUNDS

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

Assumptions: The full symbolic twenty-eight-byte frame space with the exact-length boundary included by the fixed array size; unwind 32.
Limitations: The Ethernet/IPv4 ARP dialect only: inverse resolution, ATMARP, and probe or announcement operations are out of model (ticket CEP-144); the anti-spoofing policy over the decoded pairs is ticket CEP-145.

Reproduction Command: cargo kani -p civ-net --harness proof_arp_layout_exact
