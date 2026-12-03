# AddressSpace::map_leaf_entry

Function ID: MEM-a65 (domain MEM)

## Tier 1: Beginner

The one engine behind map_4k, map_2m, and map_1g: it walks to the target depth, allocating intermediate tables on the way and recording each for rollback, then places the pre-encoded leaf. An occupied slot of the same granularity is a double map; an occupied child table under a leaf-capable slot is an overlap refusal; an empty child table is released and its pointer replaced by the leaf. Any failure rolls back every table the call allocated.

## Tier 2: Silicon Reality

O(target_depth) descends with one O(1) allocation each; one O(512) occupancy scan and one O(512) scrub when a leaf replaces an empty child; rollback O(fresh tables * 512) on the error paths. The rollback record holds four links, enough for the deepest walk (a 5-level 4 KiB map). Because all three granularities share this engine, their transactional and overlap behavior cannot drift apart between levels or modes. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; every error path restores the pre-call hierarchy (the fresh-table release scrubs to zero).
2. Truncation: the leaf was encoded by the shared codec, so no address bits are silently dropped here.
3. Wrapping: slot indices are shift-masked into 0..=511 for any input address.
4. Error codes: DoubleMap over an occupied same-granularity slot; Overlap for a coarser covering leaf or occupied finer mappings; ArenaExhausted with full rollback; InvalidEntry for structurally impossible intermediates.
