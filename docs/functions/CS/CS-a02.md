# CapabilityTable::alloc

Function ID: CS-a02 (domain CS)

## Tier 1: Beginner

Allocates a new capability with the requested rights on a target object and returns its handle. The handle is the only way to use the capability later.

## Tier 2: Silicon Reality

O(1): the intrusive free list threaded through the slot array makes free-slot choice one pop (head load, link load, head store), plus five field writes and one accounting update; this is the allocation lower bound (ticket CEP-13, closed at this increment). Slots hand out in LIFO order after revocations, and reused slots keep their advanced generation, so old handles cannot match. Capacity is bounded to u32::MAX slots at construction, making the u32 slot-index narrowing exact. The free-list integrity invariant (chain covers exactly the free slots, each once) is pinned by the Kani harness proof_free_list_covers_free_slots.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: the u32 slot-index narrowing is exact under the construction-time capacity bound (backing length <= u32::MAX, validated in new).
3. Wrapping: allocated counter is bounded by capacity (proven).
4. Error codes: TableFull exactly when the free list is empty; exhaustion exactness pinned by test_table_exhaustion_exact and test_free_list_lifo_reuse.
