# AddressSpace::clear_leaf_release_upward

Function ID: MEM-a99 (domain MEM)

## Tier 1: Beginner

The post-enqueue clear-and-release step of the unified unmapping engine: clears the leaf slot, then walks the recorded chain upward, releasing every intermediate table the clearing left empty. Infallible for a chain the resolution step recorded over the same state, which makes the caller's enqueue the only abort point of any unmap path.

## Tier 2: Silicon Reality

O(1) leaf clear plus O(levels * 512) worst-case occupancy scans and scrubs on the release walk. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; absence is the typed NotMapped from the resolution step, never a default table.
2. Truncation: none; the decoded mapping is the codec's exact record.
3. Wrapping: the release walk's indices are bounded by the arena's table bound.
4. Error codes: the resolution step forwards NotMapped, GranularityMismatch, InvalidEntry, and ReservedFlags; the clear step is infallible for a resolved chain.
