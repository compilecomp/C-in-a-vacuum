# walk_free_list

Function ID: MEM-b10h (domain MEM)

## Tier 1: Beginner

The Kani free-list walker: follows the intrusive links stored in the free slots' own bytes and returns the listed-slot count and seen bitmask while asserting link domain, no repeats, and no live slot on the list.

## Tier 2: Silicon Reality

O(capacity) within the 4-slot model: one eight-byte little-endian read per listed slot through the same SlotBytes primitive the allocator uses, so the walker cannot diverge from the allocator's own link interpretation. The seen bitmask makes duplicate detection constant-time per slot. This is the byte-resident analog of the capability table's free-list-covers-free-slots proof.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: links are asserted below the model capacity before the u32 narrowing.
3. Wrapping: none.
4. Error codes: assertion failures abort the enclosing harness with a counterexample.
