# PageTableArena::alloc_table

Function ID: MEM-a32 (domain MEM)

## Tier 1: Beginner

Pops the head of the free list and returns that table's index. The handed-out table is all-zero by construction: it was zeroed at construction or scrubbed at release, and popping clears the link slot. Accounting gains exactly one allocated table.

## Tier 2: Silicon Reality

O(1): two loads, two stores, one counter increment. The link read is validated against the table range so a corrupted free-list link surfaces as a typed InvalidEntry instead of an out-of-bounds index; the pop mutates nothing on that path. Allocation order is LIFO, which makes reuse deterministic: the most recently released table is the next one handed out. Combined with the arena's release scrub, the invariant a freshly allocated table is empty is what makes rollback-by-release safe for the mapping walks.

## Silent Failure Checklist

1. Fallbacks: none; exhaustion is a typed error, not a zero index or a retry.
2. Truncation: the link value is compared as u64 against the table count before any cast.
3. Wrapping: the counter moves by one on success and never on failure; allocated plus free equals the total at all times.
4. Error codes: ArenaExhausted when the list is empty; InvalidEntry when the head's link is corrupt (the fail-closed detector for external backing writes).
