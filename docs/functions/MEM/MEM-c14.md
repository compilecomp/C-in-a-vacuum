# test_five_level_walk_matrix

Function ID: MEM-c14 (domain MEM)

## Tier 1: Beginner

Unit and property test: walks every granularity through the PML5 in 5-level mode. It pins the 4 KiB round trip with four fresh tables and the full release cascade, the 2 MiB map and unmap with the LargePage event and the cascade including the PML4-level table, the 1 GiB map and unmap with the HugePage event and interior queries, the PML5-slot isolation property (two PML5 indices never alias), and the cross-granularity overlap classifications inside the PML5.

## Tier 2: Silicon Reality

The accounting anchors are exact counts (4, 3, and 2 fresh tables for the three granularities' first maps, and back to baseline after each unmap), so a walk that targeted the wrong depth fails the count, not a fuzzy witness. Interior queries answer with the leaf base at both the 4 KiB and 2 MiB offsets, and the overlap family pins Overlap for maps under a leaf and GranularityMismatch for unmaps under it. Adversarial-dominant; the happy paths are round-trip baselines inside the adversarial families.

## Silent Failure Checklist

1. Fallbacks: n/a; test artifact.
2. Truncation: n/a; no encodable-window inputs here beyond the pool-exclusion family.
3. Wrapping: accounting totals are asserted after every operation (allocated plus free equals 16).
4. Error codes: NonCanonical, NonCanonical57, GranularityMismatch, and Overlap classifications are pinned by name.
