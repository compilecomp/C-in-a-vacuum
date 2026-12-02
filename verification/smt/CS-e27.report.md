CEP-SMT VERIFICATION REPORT

Target: civ-fs CS-e27 subject (harness proof_journal_replay_crash_consistent)
Property: P-FS-JOURNAL-CRASH-CONSISTENT: Crash-point exactness and idempotence of journal recovery: with one BEGIN-plus-two-WRITE transaction whose COMMIT record exists exactly on the non-crash arm, recovery reports and applies the transaction iff the marker exists (byte-exact payload replay, counts exactly one and two), leaves both target blocks byte-identical to the pre-recovery image on the crash arm, repairs the whole region to all-zero, and a second recovery is byte-identical idempotent.
Profile: MEMORY_MODEL + BOUNDS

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

Assumptions: A 640-byte backing with a four-record region, fully symbolic 64-byte payloads against two data-region targets, one symbolic crash bit, owned whole-block and whole-backing frozen copies as witnesses; unwind 352.
Limitations: One transaction, two writes, one crash point (the single COMMIT marker): a committed prefix before a partial trailing transaction, journal wraparound (ticket CEP-139), torn mid-log records, and forged self-consistent records are covered by the unit matrix or declared residuals, not the model.

Reproduction Command: cargo kani -p civ-fs --harness proof_journal_replay_crash_consistent
