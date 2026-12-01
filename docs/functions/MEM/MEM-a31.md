# PageTableArena::new

Function ID: MEM-a31 (domain MEM)

## Tier 1: Beginner

Builds the page-table arena over a caller-provided u64 backing: it validates that the backing is a whole number of 512-entry tables within the u32 index ceiling, zeroes every word, and chains every non-root table onto an intrusive free list. Table 0 is reserved as the root PML4.

## Tier 2: Silicon Reality

O(1) validation (length, whole-table multiple, index ceiling), one O(words) zeroing pass, and one O(tables) reverse-order chain build fused after it; the zeroing pass is a lower bound, not overhead, because caller-supplied contents are unconstrained and a deterministic no-phantom-mapping state requires writing every word once. Failed validation writes nothing. The frame model is fixed: table i occupies backing[i * 512 .. (i + 1) * 512] and models physical frame i at base i * 4096, so every intermediate entry this arena feeds a walk is a real hardware-walkable frame address.

## Silent Failure Checklist

1. Fallbacks: none; an invalid backing is refused before any write and no arena exists on error.
2. Truncation: the table count is computed by exact division and compared against the u32 ceiling; it is never narrowed silently.
3. Wrapping: the backing length equals table_count * 512 by validation, so first-slot arithmetic cannot overflow usize for any backing that exists.
4. Error codes: InvalidArgument for an empty backing, a length not divisible by 512, or a table count above the u32 index ceiling.
