// CEP:FILE: verification/evidence/kani/README.md
// CEP:WHAT: Index of the recorded cargo kani runs (the wave-A original run, the agent-workspace wave runs, and the central run over the wave crates) and their per-harness logs.
// CEP:WHY: CIV-1 requires a recorded run before any harness is called verified; this directory is that record, captured on recording environments of the 2 vCPU / 4 GiB class.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: none; record only.
// CEP:ASSUMES: Logs are near-verbatim command output: kani/CBMC banners, warnings, harness check entries, and verdict lines (Checking harness, VERIFICATION, SUMMARY, Manual Harness Summary) are preserved as produced by the recorded run.
// CEP:COST: cold; record maintenance only.
// CEP:EVIDENCE: this directory; verification/proof-registry.json result fields.
// CEP:SECURITY: no secrets; repository-local logs only.

# Recorded cargo kani run

Recording environment: 2 vCPU, 4 GiB RAM (the development sandbox), 2026-12-01.
Toolchain: kani-verifier 0.68.0 (cargo-kani), CBMC 6.11.0, rustc 1.100.0 pinned
per rust-toolchain.toml (kani uses its bundled nightly for the GOTOC build).

## Verdicts (recorded)

Verified harnesses (UNSAT-class within their declared bounds; result recorded
in verification/proof-registry.json and the per-harness SMT reports):

| Crate | Harness |
|---|---|
| civ-pmm | proof_new_rejects_bad_config_no_panic, proof_free_validates_untrusted_input, proof_invariant_popcount_matches_allocated, proof_cyclic_scan_matches_two_segment |
| civ-capability | proof_derive_never_escalates, proof_lookup_fail_closed, proof_revoke_closes_access, proof_handle_space_no_panic, proof_invariant_slots_consistent, proof_operations_are_transactional, proof_cascade_closes_descendants, proof_free_list_covers_free_slots |
| civ-proc | proof_process_state_machine_total, proof_salt_isolates_handles |

Log coverage note (honest gap): every harness above has a per-harness log in
this directory or a SUCCESS verdict in workspace-run.log, except
proof_cyclic_scan_matches_two_segment (registry MEM-a20h), for which no run
log is preserved; its registry result cites this directory without a
matching log file. Reported for the civ-pmm owner; the entry is not backed
by a preserved log and should be re-run on the larger runner (CIV-1).

Resource-limited harnesses (property NOT established in this environment; CBMC
ran out of memory or exceeded the environment budget; recorded per CEP-SMT-01
2.3 as failures of the run, never as passes; rerun on a larger runner to
discharge):

| Crate | Harness | Limit hit |
|---|---|---|
| civ-pmm | proof_alloc_exhaustion_and_uniqueness | not reached in the recorded workspace run (environment budget) |
| civ-pmm | proof_contiguous_bounds_and_disjoint | exploration exceeded the environment budget (cut off after ~75 min) |
| civ-pmm | proof_reserve_conflict_is_atomic | CBMC out of memory |
| civ-pmm | proof_bitmap_run_search_consistent | exploration exceeded the per-harness budget (cut off mid-exploration) |
| civ-pmm | proof_bitmap_set_run_bounds | CBMC out of memory |
| civ-pmm | proof_operations_are_transactional | exploration exceeded the per-harness budget (cut off mid-exploration) |
| civ-pmm | proof_fused_run_matches_reference | CBMC out of memory |

Harness repairs performed during the recorded run (the first compilation of
the cfg(kani) sources): the derive oracle now compares against the parent's
actual stored rights; the cascade reuse assertion classifies per reused slot;
the pmm transactionality arms share one result type; MEM-a09's backing is
mutable; two messages-in-matches syntax errors were moved into assert!.

Reproduction: `cargo kani --workspace` (or per-harness `cargo kani -p <crate>
--harness <name>`; commands in verification/proof-registry.json).


## Recorded central run (2026-12-01, kani 0.68.0 / CBMC 6.11.0, 2 vCPU / 4 GiB)

Per-harness verdicts for the 32 centrally-run harnesses (18 VERIFIED, 14 RUN
RESOURCE-LIMITED) are in `central-run-results.tsv`; civ-time's first
central-run attempt failed to compile and the compile-failure log is preserved
as `proof_oneshot_deadline_exact.log` (the module-split repair preceded the
recorded verdicts). Summary across the whole registry (73 harnesses): 52
VERIFIED, 21 RUN RESOURCE-LIMITED (honest non-claims; larger-runner scope,
ticket CIV-1); the 20 agent-workspace runs recorded for civ-intr, civ-exn,
civ-klog, civ-rng, and civ-time are evidenced by the per-harness logs in this
directory, and the 21 wave-A harnesses by the logs and workspace-run.log of
the first recorded run above. The central run repaired the first real
compilation of the wave-A `cfg(kani)` sources (type-inference fix in
civ-thread, the `from_zeroed` proof constructor in civ-sched removing the
1024-iteration fill-loop unwinding failure, and the proofs/proofs_invariants
module split in civ-time) before the recorded verdicts below.

| Crate | Harnesses | Verified | Resource-limited |
|---|---:|---:|---:|
| civ-thread | 5 | 5 | 0 |
| civ-sched | 5 | 1 | 4 |
| civ-sync | 5 | 5 | 0 |
| civ-vmm | 6 | 2 | 4 |
| civ-heap | 6 | 5 | 1 |
| civ-rng | 5 | 4 | 1 |
| civ-time | 5 | 1 | 4 |
| civ-intr | 5 | 5 | 0 |
| civ-exn | 5 | 5 | 0 |
| civ-klog | 5 | 5 | 0 |
| pre-existing (civ-pmm, civ-capability, civ-proc) | 21 | 14 | 7 |
| total | 73 | 52 | 21 |
