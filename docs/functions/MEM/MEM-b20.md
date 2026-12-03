# proof_split_1g_coalesce_roundtrip_neutral

Function ID: MEM-b20 (domain MEM)

## Tier 1: Beginner

Kani proof harness: the 1 GiB demotion and promotion pair is an identity. After map_1g, split_leaf_1g, and coalesce_pages_1g over a symbolic leaf, the coalesce returns the exact original leaf, the covering query equals the pre-split answer, the accounting returns to the post-map value with allocated plus free equal to the total, and the two events drain in FIFO order as one Split then one Coalesce naming the same base.

## Tier 2: Silicon Reality

Symbolic execution over a four-table arena with symbolic canonical 1 GiB-aligned va, in-window above-pool pa, and validated flags; unwind bound 2100 covers both engines' 512-entry loops. Registered in verification/proof-registry.json as MEM-b20; result UNVERIFIED (registered; pending the central run). The round trip exercises the PD-level leaf children the split writes and the PDPT-level leaf the coalesce mints, so both directions of the third leaf class are inside the property.

## Silent Failure Checklist

1. Fallbacks: n/a; proof artifact (assertions, not error propagation).
2. Truncation: the exact leaf equality is the statement that no field drifted.
3. Wrapping: the accounting totals are asserted against the arena size.
4. Error codes: the harness pins the Split then Coalesce FIFO order.
