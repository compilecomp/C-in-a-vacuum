# PageTableArena::free_table

Function ID: MEM-a33 (domain MEM)

## Tier 1: Beginner

Releases one table back to the free list. The table is scrubbed first, so a released table carries no entries and a later reallocation cannot inherit a stale mapping. The reserved root, out-of-range indices, and indices already on the free list are refused with typed errors.

## Tier 2: Silicon Reality

O(512) scrub plus an O(free tables) membership walk that is cycle-bounded, so the worst case is linear in the arena size and total regardless of link corruption. The membership walk is the direct observation behind the double-free classification: no bitmap or shadow counter that could drift. Accounting is unchanged on every refusal. The caller must own the named table (an intermediate still linked into a hierarchy must be unlinked by its owner first; the address space does this after clearing the parent slot).

## Silent Failure Checklist

1. Fallbacks: none; every refusal is typed and mutates nothing.
2. Truncation: n/a; indices are u32 and validated against the table count.
3. Wrapping: the counter moves by one on success only; the bounded membership walk terminates on any link state.
4. Error codes: InvalidArgument for the reserved root or an out-of-range index; TableNotAllocated for a double free.
