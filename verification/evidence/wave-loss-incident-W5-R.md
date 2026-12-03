# W5-R staging report — civ-vmm wave-4/5 restoration increment

TASK-ID: W5-R (wave-5 restoration build agent) + orchestrator reconciliation.
Date: 2026-12-03. Repo state at start: origin/main 1832ee3 with the wave A/B/C
integration; the wave-4 build (which produced this increment originally) was
lost to a sandbox recycle before any commit, violating the owner's
commit-every-wave directive; this increment re-lands it.

## Tickets

- CEP-99 (LA57 5-level paging scope for civ-vmm): NARROWED. Model scope
  complete: PageLevels mode value (Four/Five) with from_la57 and the from_cr4
  CR4-image interpreter (LA57-requires-PAE fail-closed gate), 57-bit
  canonicality with the typed NonCanonical57 refusal, the PML5 walk level via
  the shared walk engine at both level counts, mode-aware 2 MiB/1 GiB target
  depths (LARGE/HUGE_LEAF_DEPTH_FROM_BOTTOM). Pinned by Kani harnesses
  MEM-b13..b16 (registered UNVERIFIED pending the central run) and matrices
  MEM-c13 (LA57 boundary and CR4) / MEM-c14 (five-level walk). Remaining
  scope: the CR4 register read itself (kernel-core port scope, by design; the
  crate interprets the caller-supplied image).
- CEP-100 (huge-page promotion and demotion): CLOSED. split_leaf_2m /
  split_leaf_1g demotion and coalesce_pages_2m / coalesce_pages_1g promotion
  over the shared engines split_leaf_at_depth (read-only whole-run
  pre-validation, alloc, pre-swap Split enqueue, 512-child fill, one-store
  link, byte-identical release on every failure) and coalesce_pages_at_depth
  (whole-range uniformity/contiguity/alignment inspection over the entries,
  read-only leaf mint, pre-swap Coalesce enqueue, one-store swap, scrubbed
  child release). Neutrality and transactionality pinned by MEM-b17..b22
  (registered UNVERIFIED) and matrices MEM-c16 / MEM-c17.
- CEP-102 (1 GiB leaf support at the PDPT level): CLOSED. map_1g / unmap_1g
  through the unified walk engine (map_leaf_entry / unmap_leaf),
  entry::encode_1g_leaf (PS at level three, 1 GiB alignment class),
  cross-granularity overlap refusals against 4 KiB and 2 MiB in both
  directions, plus the 1 GiB split/coalesce pair. Pinned by MEM-c15 and
  round-trip harnesses MEM-b18 / MEM-b20 (registered UNVERIFIED).

## Incident disclosure (the wave-4 loss)

The original wave-4 build of this increment completed its agents but the
sandbox was recycled before any commit or push; the working tree was lost
(none of the wave-4 output survived under /home/z/my-project). The 04:53 UTC
session began a re-materialization from in-context memory; files restored
verbatim (addr, arena, entry, error, flags, levels, space, tlb, large, walk,
proofs, proofs_space) plus reconstructed walk.rs landed at 04:55-05:03. The
W5-R build agent (launched 05:33) rebuilt the missing artifacts (huge.rs,
proofs_levels.rs, proofs_huge.rs, three test files, the regression matrices,
Rosetta docs a56..a77, SMT report skeletons b13..b22, the walk_covering
classification repair) before dying at ~06:16 with a context deadline; the
orchestrator reconciled its partial output with the reconstructed huge.rs
(matching the agent's public API a69..a77, the coalesce return shape
Result<(u64, MapFlags)>, and the slot-leaf GranularityMismatch taxonomy),
fixed its two import defects, split proofs_huge.rs into proofs_huge.rs +
proofs_huge_txn.rs (FV-1 400-line limit), minted MEM-a78 for
inspect_uniform_range, and merged the registries centrally. No verification
claims were made during the uncommitted gap; the checkpoint commit 329932a
(branch w4-restore) recorded the partial state honestly before any gate ran.

## Confirmed bugs found and fixed

1. walk_covering deepest-level classification defect (agent W5-R, confirmed):
   a legal not-present 4 KiB transition leaf (map mints it, unmap returns it)
   was misread as a structurally impossible intermediate at the levels above,
   because the deepest-level leaf check ran after the not-present
   classification. Repair: the deepest level's non-large entry resolves as
   the leaf (present or not) before the not-present classification, which
   belongs only to the levels above. Regression matrix: 50 tests per
   standards 61.3 (1 exact trigger + 5 boundary + 10 type/size + 14 context
   + 20 near-miss negative) at
   source/kernel/civ-vmm/tests/regression/vmm_walk_geometry_matrix.rs and
   vmm_walk_negative_matrix.rs over the shared scaffold.
2. map_2m pre-unification walk (restored large.rs): the restored map_2m
   carried the pre-CEP-99 manual 4-level-only walk, inconsistent with the
   walk engine's documented contract. Repair: map_2m is a thin wrapper over
   map_leaf_entry at the mode-aware target depth (behavior identical in
   4-level mode, LA57-correct in 5-level mode).
3. proofs_huge.rs import defects (agent draft): TABLE_FRAME_BYTES imported
   from addr (lives in entry), LARGE_FRAME_BYTES imported from entry (lives
   in addr). Repaired before first compile.

## Proof registry entries

Ten entries appended centrally by the orchestrator (MEM-b13..b22), full
JSON objects with design.md 14.3 + CEP-SMT-01 fields, result
"UNVERIFIED (registered; central cargo kani run pending, per
verification/README.md CIV-1 protocol)", evidence_class E0, reviewer "wave-5
restoration build (agent W5-R build + orchestrator reconciliation); central
run pending", spec_version "design.md CIV-MASTER-001 rev 1.2". See
verification/proof-registry.json.

## Rosetta rows

37 rows appended to docs/registry.json: MEM-a56..a66, a68, a69..a78
(functions), MEM-b13..b22 (harnesses), MEM-c13..c17 (matrices). MEM-a67 is
unassigned (no function minted it; no doc claims it). Docs written by agent
W5-R (a56..a77, b13..b22, c13..c17) and the orchestrator (a78) under
docs/functions/MEM/.

## Compliance ledger row

Appended at verification/compliance-ledger.md (the "civ-vmm wave-4/5
restoration increment" row); gate rows for cargo test --workspace (337/337)
and cargo kani (133 registered harnesses) refreshed; registered-artifact
counts updated (proof-registry 133, smt reports 133, registry.json 628).

## Gates (orchestrator run, CARGO_TARGET_DIR=target-W5-R)

- cargo fmt -p civ-vmm: exit 0
- cargo clippy -p civ-vmm --all-targets -- -D warnings: exit 0 (0 findings)
- cargo test -p civ-vmm: exit 0 (62 passed, 0 failed: unit targets + the
  50-test regression matrix + levels/1g/huge matrices)
- cargo test --workspace: exit 0 (337 passed, 0 failed)
- cargo doc -p civ-vmm --no-deps --document-private-items: exit 0 (0 warnings)
- cargo run -p cep_lint -- source/kernel/civ-vmm: see final run below

## Deviations

1. The 10 new harnesses are UNVERIFIED by declaration (the central cargo
   kani run has not happened for this increment; CIV-1 protocol). No kani
   claim is made anywhere for MEM-b13..b22.
2. MEM-a67 is an unassigned hole in the a-series (no function minted it; the
   lint checks minted-vs-registered agreement, not contiguity).
3. The wave-4 sandbox loss itself is the recorded process deviation,
   disclosed above; the remedy is the owner's commit-and-push-every-wave
   policy, now in force.
4. Severity-2 magic-number findings remain in test scaffolding literals
   (pre-existing deviation class, recorded deviation 8 in the compliance
   ledger); no severity-0/1 findings remain on the kernel scan.
