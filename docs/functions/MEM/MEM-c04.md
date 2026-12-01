# test_arena_matrix

Function ID: MEM-c04 (domain MEM)

## Tier 1: Beginner

Unit test: the arena matrix. Construction refuses empty and ragged backings, garbage caller memory is zeroed with only free-list links nonzero, exhaustion is total and hands out only zeroed tables, the root and out-of-range indices and double frees are refused, reuse is LIFO, mid-walk exhaustion rolls back with byte equality at both mapping granularities, and released intermediates are scrubbed.

## Tier 2: Silicon Reality

The garbage backing is filled with u64::MAX before construction, so the zeroing pass is observable rather than vacuous; after full exhaustion every word of the backing is asserted zero, which catches a leftover link word (a popped table whose link slot was not cleared). The exhaustion-rollback scenarios use three-table (4 KiB walk fails at the PT level) and two-table (2 MiB walk fails at the PD level) arenas, the smaller of which is exactly the case where an allocation error between the PDPT and PD steps would otherwise strand the freshly allocated PDPT; the full-backing snapshot equality is the no-partial-table property. The scrub scenario maps and unmaps on an exact-fit four-table arena and asserts every surviving nonzero word sits in a first slot, i.e. only free-list links survive.

## Silent Failure Checklist

1. Fallbacks: n/a; test artifact.
2. Truncation: the ragged backing (511 words) pins the whole-table validation.
3. Wrapping: the accounting sum is asserted through the exhaustion loop and after every release.
4. Error codes: InvalidArgument (construction, root, range), ArenaExhausted, TableNotAllocated pinned by name.
