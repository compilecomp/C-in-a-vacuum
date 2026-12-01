# Slab::slot_mut

Function ID: MEM-a51 (domain MEM)

## Tier 1: Beginner

Validates a handle and returns its live slot's byte range for exclusive access, or a typed error.

## Tier 2: Silicon Reality

O(1): the same three validation checks as free plus one slice split. The returned borrow is tied to the enclosing mutable borrow of the slab, so no other slab operation can interleave while the caller holds the slot; that borrow tie is the mechanical half of the no-aliasing guarantee, the generation check is the lifetime half. Every object access revalidates, so use-after-free fails closed here rather than corrupting a neighbor.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: the byte range is computed from the validated slot index and object size with checked arithmetic.
3. Wrapping: the slot arithmetic is checked and the in-range fallback error is InvalidSlot (unreachable within the construction invariant, retained defense).
4. Error codes: InvalidSlot, SlotNotLive, StaleHandle exactly as free; pinned by test_free_refuses_forged_and_stale_handles and Kani harness MEM-b09.
