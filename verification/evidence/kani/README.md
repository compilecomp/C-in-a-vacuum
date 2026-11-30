// CEP:FILE: verification/evidence/kani/README.md
// CEP:WHAT: Index of the recorded cargo kani run and its per-harness logs.
// CEP:WHY: CIV-1 requires a recorded run before any harness is called verified; this directory is that record, captured on the recording environment (2 vCPU, 4 GiB).
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: none; record only.
// CEP:ASSUMES: Logs are trimmed of per-path exploration spam; verdict lines (Checking harness, VERIFICATION, SUMMARY, Complete, CBMC failure notes) are preserved verbatim.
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
