# AddressSpace::walk_to_leaf_table

Function ID: MEM-a77 (domain MEM)

## Tier 1: Beginner

Walks from the root, read-only, down to the table that holds the target slot for a split or a coalesce, at either coarse granularity. A large entry at a leaf-capable level above the target is the coarser covering leaf and classifies as a granularity mismatch; a large entry anywhere else is structurally impossible; an absent level is not mapped. It never mutates anything.

## Tier 2: Silicon Reality

O(target_depth) read-only descends (2 or 3 levels for the 1 GiB and 2 MiB classes in 4-level mode, one more in 5-level mode); each level is one decode plus one bounds check. Sharing one step keeps the demotion and promotion paths' blocked-entry and absence classifications identical across both granularities and both mode counts. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; absence is a typed NotMapped, never a default table.
2. Truncation: none; decode masks the address and flag fields exactly.
3. Wrapping: the frame index bounds check keeps the child table inside the arena.
4. Error codes: NotMapped when any level is absent; GranularityMismatch at a coarser leaf-capable level; InvalidEntry for a structurally impossible entry; ReservedFlags from decode.
