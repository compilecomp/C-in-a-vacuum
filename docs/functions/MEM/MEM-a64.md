# AddressSpace::walk_covering

Function ID: MEM-a64 (domain MEM)

## Tier 1: Beginner

Walks from the root, read-only, to find the leaf covering an address, whatever its granularity: a 4 KiB leaf at the deepest level (a dormant not-present transition entry included), or a PS-set 2 MiB or 1 GiB leaf at the page-directory or PDPT level. It answers with the table, slot, and shift of that leaf, or nothing when a level is absent. Query and protect both resolve their target through this one walk.

## Tier 2: Silicon Reality

O(index_count) decodes (4 or 5 levels); no allocation, no mutation. A PS bit outside the PDPT or PD levels, and a not-present entry anywhere above the deepest level, classify as InvalidEntry (the model's links are always present); the deepest-level check runs before the not-present classification so a legal dormant 4 KiB leaf is located exactly like a dormant large leaf. The deepest-level classification is pinned by the 50-test walk-geometry regression matrix. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; an absent level answers Ok(None), never a default leaf.
2. Truncation: none; decode masks the address and flag fields exactly.
3. Wrapping: no arithmetic beyond shifts and masks.
4. Error codes: ReservedFlags from decode for unknown bits; InvalidEntry for a misplaced PS bit or a not-present intermediate; InvalidEntry from the frame bounds check.
