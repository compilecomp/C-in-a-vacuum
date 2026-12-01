# Slab::alloc

Function ID: MEM-a43 (domain MEM)

## Tier 1: Beginner

Hands out one object slot from the head of the intrusive LIFO free list and returns a generation-stamped handle for it.

## Tier 2: Silicon Reality

O(1): one link read from the popped slot's own bytes (the civ-capability next_free pattern moved into the object backing), one link-domain check, one metadata write, one counter update, and at most one object-length zero fill. No scan, no allocation. The cache cost is one cache line for the slot plus one for its metadata word; the link stays hot precisely because it lives in the slot being handed out. Zero-on-alloc costs one full-slot memset, which is the documented price of the no-disclosure mode.

## Silent Failure Checklist

1. Fallbacks: none; a full slab returns Exhausted before any mutation. With zero-on-alloc off, bytes 8..object_size surface prior backing contents and bytes 0..8 surface the slab-written free-list link (a slot index): a bounded internal-state disclosure documented as the off-mode residual.
2. Truncation: the popped link is validated against the capacity before becoming the new head, so a corrupt link cannot widen the index space.
3. Wrapping: the live counter is u64 and bounded by the u32 capacity ceiling, so the increment cannot wrap.
4. Error codes: Exhausted only on the reachable path; InvalidSlot is retained defense on the unreachable link-domain path.
