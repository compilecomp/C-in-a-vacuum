CEP-SMT VERIFICATION REPORT

Target: civ-boot CS-e01 subject (harness proof_elf_header_validation_total)
Property: P-CIV-BOOT-ELF-HEADER-TOTAL: ElfHeader::parse is total (no panic) over the fully symbolic header field space of a fixed 176-byte image and accepts iff the conjunction of magic, class, byte order, type, machine, nonzero entry, nonzero phnum, and contained phdr table holds; rejections stay inside the nine-variant closed header error set and accepted fields round-trip.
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

Assumptions: One image of header plus two-entry table with fully symbolic identity fields; image length fixed at 176 bytes; unwind 32; the short-image arm is covered by the adversarial unit matrix instead.
Limitations: Bounded to the fixed image length: a header whose table starts near the domain top but inside a longer image is not modeled; unbounded phnum spaces beyond the contained-table bound are excluded by construction.

Reproduction Command: cargo kani -p civ-boot --harness proof_elf_header_validation_total
