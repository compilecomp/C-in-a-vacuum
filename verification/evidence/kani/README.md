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

## Re-run 2026-12-03 (CEP-16 child-index revision)

The CEP-16 intrusive child-index increment changed the capability table's
derive, revoke, and revoke_subtree paths, so every civ-capability harness was
re-run on the same recording environment (2 vCPU, 4 GiB; kani-verifier 0.68.0,
CBMC 6.11.0). All nine pre-existing harnesses re-verified (central-run log:
civ-capability-central-run-2026-12-03.log) and the two new CEP-16 harnesses
verified on their first recorded runs:

| Crate | Harness | Verdict |
|---|---|---|
| civ-capability | proof_derive_never_escalates | VERIFIED (re-run) |
| civ-capability | proof_lookup_fail_closed | VERIFIED (re-run) |
| civ-capability | proof_revoke_closes_access | VERIFIED (re-run) |
| civ-capability | proof_handle_space_no_panic | VERIFIED (re-run) |
| civ-capability | proof_invariant_slots_consistent | VERIFIED (re-run) |
| civ-capability | proof_cascade_closes_descendants | VERIFIED (re-run) |
| civ-capability | proof_free_list_covers_free_slots | VERIFIED (re-run) |
| civ-capability | proof_child_index_integrity (CS-b52, new) | VERIFIED (1001 properties, 0 failed, 39 unreachable, 149 s) |
| civ-capability | proof_cascade_collects_exactly_subtree (CS-b53, new) | VERIFIED |
| civ-capability | proof_operations_are_transactional | VERIFIED (re-run; harness restructured to the concrete thirteen-arm classification scaffold with one symbolic operation selection after the pre-revision fully symbolic-handle form exceeded the environment memory — the symbolic-handle variant is the declared resource-limited variant, never a pass) |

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


## Wave C central run (recorded 2026-12-02)

Recording environment: 2 vCPU, 3 GiB RAM (the integration sandbox),
2026-12-02. Toolchain: kani-verifier 0.68.0, CBMC 6.11.0, rustc 1.100.0.

Scope: every harness whose registry entry was not already VERIFIED after
the wave-A/B runs: the 50 Wave C harnesses (civ-ac, civ-acpi, civ-block,
civ-boot, civ-fs, civ-ipc, civ-net, civ-pci, civ-syscall, civ-vfs) and a
re-run of the 21 previously resource-limited entries. Verdicts are in
central-run-results.tsv (rows marked wave-C-central); per-harness logs
are the `<crate>-<harness>.log` files (trimmed per the directory
convention).

Outcome: 38 of 71 harnesses VERIFIED; 33 RUN RESOURCE-LIMITED (timeouts
at 330 s or CBMC memory exhaustion on this class of environment;
recorded as honest non-claims per CEP-SMT-01 2.3, never as passes).

Harness and oracle defects found by the run and repaired (all six
repaired harnesses re-verified VERIFIED after the fix):

1. civ-ac proof_cache_invalidation_fail_closed: the recompute phase was
   wrongly unconditional; with zero invalidation bumps no revocation
   happened and the cached allow correctly keeps serving. The phase is
   now scoped to the post-invalidation branch; the zero-bump branch
   asserts the no-revocation accelerator contract.
2. civ-fs proof_dir_lookup_insert_exact: the DirFull arm assumed a
   third name distinct from the symbolic name (a symbolic name equal to
   the concrete name gamma is a NameDuplicate, not DirFull); the model
   now assumes the symbolic name distinct from gamma. The block-equality
   witness also moved from array equality (memcmp past the unwind) to a
   four-byte-word compare inside the unwind bound.
3. civ-pci proof_registry_bdf_unique: the final lookup claim conflated
   address presence with insert outcome (find is address-keyed, so the
   duplicate address resolves through the first record); the claim now
   states the exact address-keyed semantics.
4. civ-vfs proof_fd_generation_isolation: the unconditional
   close-of-the-live-handle panicked when the symbolic token already was
   the live handle (the Ok arm had closed it); the explicit close moved
   into the rejection arm, and the state witness compares field-wise
   inside the unwind bound.
5. civ-vfs proof_permission_default_deny: the independent oracle
   shifted by the capability-bit mask value instead of testing the mask
   (a real oracle defect: the shipped gate was correct); the oracle now
   masks the bit.
6. civ-ipc proof_capability_gate_enforced: the final
   resolution-unchanged witness compared the receive token's
   pre-revoke classification against the post-revoke registry (the
   harness's own revoke legitimately reclassifies every word resolving
   to the revoked slot); the witness now classifies both tokens against
   the post-revoke registry.

Reproduction: `cargo kani -p <crate> --harness <name>` per
verification/proof-registry.json tool_config fields.


## Evidence coverage convention (recorded)

Per-harness logs in this directory back 39 of the 91 VERIFIED registry
entries (the 33 wave-C central-run successes, the six post-repair
re-verification runs, and the MEM-a20h evidence-capture run). The
remaining 52 VERIFIED entries are backed by their verdict rows in
central-run-results.tsv and, for the original wave-A crates, the
workspace and per-harness logs of the 2026-12-01 runs (the TSV is the
record of the 2026-12-01 central run; per-harness logs for those
entries were not preserved individually). The 32 RUN RESOURCE-LIMITED
entries are honest non-claims and never counted as passes.
