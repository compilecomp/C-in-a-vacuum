CEP-SMT VERIFICATION REPORT

Target: civ-acpi CS-e08 subject (harness proof_tabledir_parse_bounded)
Property: P-CIV-ACPI-TABLEDIR-PARSE-BOUNDED: Directory parsing is total, in-bounds, and exact-count over a bounded symbolic XSDT: acceptance holds exactly for well-formed lengths (header minimum, slice maximum, whole multiple of the entry size) with every entry nonzero; malformed length classes are exactly the BadLength arm; zero entries are exactly the ZeroAddress arm; and on acceptance the entry count is exactly (length minus header) over the entry size with every written backing entry nonzero.
Profile: INVARIANT + BOUNDS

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

Assumptions: A fifty-two-byte XSDT (header plus two u64 entries) with fixed signature and revision, a symbolic declared length from zero to sixty, symbolic entry addresses, and a construction-time checksum fixup over the declared window so the length properties are isolated; unwind 96.
Limitations: The XSDT form with two entries only: the RSDT four-byte-entry form, longer directories, the checksum-failure arm, and the backing-capacity arm are covered by the unit matrix, not the model.

Reproduction Command: cargo kani -p civ-acpi --harness proof_tabledir_parse_bounded
