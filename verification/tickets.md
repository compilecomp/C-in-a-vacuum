// CEP:FILE: verification/tickets.md
// CEP:WHAT: The repository ticket ledger resolving every CEP-n and CIV-n ticket cited in code comments and evidence records.
// CEP:WHY: Standards 10.10 bans anonymous or unresolvable work markers; a ticket citation is only meaningful if it resolves to a registered row with an owner and a disposition.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: none; record only.
// CEP:ASSUMES: Tickets cited in code must exist here in the same commit that cites them; the ledger is updated with every change that adds or resolves a ticket.
// CEP:COST: cold; documentation maintenance only.
// CEP:EVIDENCE: mechanical resolution sweep in verification/evidence/; round-2 delta reviews.
// CEP:SECURITY: record contains no secrets.

# CIV Ticket Ledger

| Ticket | Description | Owner | Status | Opened |
|---|---|---|---|---|
| CIV-1 | Verification-tree population: record cargo kani runs and evidence artifacts for all registered proofs | civ-maintainer | narrowed (recorded run 2026-12-01, kani 0.68.0/CBMC 6.11.0: 14/21 harnesses verified, logs in verification/evidence/kani/; remaining scope: 7 harnesses resource-limited on the 2 vCPU/4 GiB recording environment need a larger runner) | scaffold increment |
| CIV-2 | Residual-risk bookkeeping entry superseded by CIV-3 (capability handle entropy) | civ-maintainer | merged into CIV-3 | threat model TM-3 |
| CIV-3 | Capability handle entropy against cross-process guessing requires the process manager | civ-maintainer | narrowed (process-manager increment landed: per-process handle-salt isolation with exact XOR-cancellation proof CS-c13; remaining scope is the hardware RNG that seeds salts, design.md 1.1.26, and process capability slot windows) | threat model TM-3 |
| CIV-4 | PMC-backed benchmark receipts require isolated, frequency-locked hardware | civ-maintainer | open | threat model TM-3 |
| CIV-5 | Cascading revocation: parent revocation invalidating derived capabilities | civ-maintainer | closed (CapabilityTable::revoke_subtree with caller-scratch worklist; closure pinned by Kani harness CS-b05 and the cascade test matrix) | capability crate docs |
| CEP-16 | Batched cascade discovery for civ-capability revoke_subtree: per-level single scan (O(capacity * depth)) or intrusive child index (O(capacity) extra state) to remove the per-frontier-entry scan | civ-maintainer | open | revoke_subtree optimality note; process-manager workload data |
| CEP-11 | Cyclic scan cursor for civ-pmm alloc: removes the wrap re-scan redundancy disclosed in the alloc OPTNOTE | civ-maintainer | closed (Bitmap::find_zero_cyclic, one load per word per call; equivalence pinned by Kani harness MEM-a20h and adversarial matrix MEM-a22) | civ-pmm alloc optimality note |
| CEP-12 | Fused run scan for civ-pmm find_zero_run: folds candidate verification into the skip loop | civ-maintainer | closed (single-pass fused scan, each word loaded at most once; equivalence pinned by Kani harness MEM-a21h and adversarial matrix MEM-a24) | bitmap find_zero_run optimality note |
| CEP-13 | Free-list slot allocation for civ-capability alloc/derive: removes the O(capacity) first-fit scan | civ-maintainer | closed (intrusive free list through SlotEntry::next_free; integrity pinned by Kani harness CS-b06 and LIFO/exhaustion tests) | capability alloc/derive optimality notes |
| CEP-14 | cep_lint dispatch defect: ATOMIC-FILE, NAMING-TYPE, CONSTANT-RETURN, DOC-TIERS, DOC-INQUISITION, SECRET-SCAN, and UNSAFE-DOC never ran in real scans (constant-return and the unsafe-doc body scan had no working primitive at all); all 28 configured rules now dispatch on every scan | civ-maintainer | closed (cep_lint 0.5.0 dispatch repair; verified by real_scans_dispatch_the_doc_scoped_rules and the 48-scenario self-test) | self-test manifest expecting zero findings on violating fixtures; the repaired DOC-SYNC gate exit |
| CEP-15 | CI DOC-SYNC live gate scanned the lint configuration file as a source target and exited 1 on main; the gate now runs the dedicated --doc-sync mode | civ-maintainer | closed (cep_lint 0.5.0; gate exits 0 on the synced repository) | the red gate at the ledger commit 26d7bcc |
| CEP-90 | cep_hunt per-commit Bloodhound infrastructure: diff-targeted fuzzing, differential execution, mutation testing, signed receipts | civ-maintainer | open | tests TEST-SCALING fields; threat model CIV-3 |
| CEP-91 | Benchmark receipt infrastructure on pinned, PMC-capable hardware per standards ch. 69 | civ-maintainer | open | every OPT-1 benchmark-pending note; threat model CIV-4 |
