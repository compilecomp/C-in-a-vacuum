# test_large_page_matrix

Function ID: MEM-c05 (domain MEM)

## Tier 1: Beginner

Unit test: the 2 MiB large-page suite. A leaf maps with two fresh tables and answers interior-address queries with its base, a second 2 MiB leaf is a double map, a 4 KiB map under the leaf and a 2 MiB leaf over occupied 4 KiB mappings are overlaps in both directions, unmap_4k under the leaf is a granularity mismatch, a 2 MiB map into a free slot of an existing page directory places the leaf without allocation (the shared-directory regression), a minted not-present 2 MiB transition leaf classifies 4 KiB walks into it with InvalidEntry and unmaps exactly like a present leaf, protect preserves the physical address and the PS bit, and unmap_2m releases every empty intermediate with exactly one LargePage event.

## Tier 2: Silicon Reality

The cross-granularity refusals are pinned with full-backing snapshots, so a refused split or promotion provably leaves the opposing mapping intact; the interior-address query resolves through one PD-level lookup (no PT descent), which is the hardware behavior for a PS leaf. The protect case is the silent-demotion guard: the replacement flags arrive without the PS bit (arguments refuse it) and the query after protect must still answer the same base address with large_page set, so a permission change that rewrote the entry without the PS bit would fail the test by turning the leaf into a table pointer. The alternate-region family ends with a 2 MiB map over a fully unmapped region, pinning that refusal is not permanent state. The empty-slot regression places a 4 KiB page in one slot of a live page directory and then a 2 MiB leaf in a different free slot of the same directory: the leaf must land with zero new allocations (an empty slot is the normal state, not a structurally impossible entry; the pre-fix defect misclassified it with InvalidEntry). The transition-leaf family mints a not-present 2 MiB leaf (map_2m applies the PS bit to the validated argument flags), then map_4k and unmap_4k into its interior must fail with InvalidEntry with a byte-identical backing snapshot, and unmap_2m of the transition leaf must return the exact minted pair with one LargePage event.

## Silent Failure Checklist

1. Fallbacks: n/a; test artifact.
2. Truncation: unmap_2m returns the exact decoded pair; protect returns the old flags exactly.
3. Wrapping: accounting asserted at two fresh tables and back to baseline after unmap.
4. Error codes: DoubleMap, Overlap (both directions), GranularityMismatch, InvalidEntry (walks into a not-present leaf), NotMapped, Unaligned, NonCanonical pinned; invalidation counts asserted per mutation.
