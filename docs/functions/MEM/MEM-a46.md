# Slab::free_with_finalize

Function ID: MEM-a46 (domain MEM)

## Tier 1: Beginner

Runs a caller-supplied destructor hook on a validated live slot's bytes, then frees the slot through the standard path.

## Tier 2: Silicon Reality

O(1) plus the hook's cost: validation runs first (a stale or forged handle never reaches destructor code), then one indirect call, then the standard release sequence (poison fill if enabled, link write, generation advance, counter update). The hook observes the object's final bytes before the release sequence, so its ordering relative to the security modes is deterministic and pinned by test: with poison-on-free enabled the hook's marker (written beyond the eight link bytes) is overwritten by the pattern, and with poison disabled the marker survives in the backing store because the release path writes only the link bytes.

## Silent Failure Checklist

1. Fallbacks: passing None runs no hook and behaves exactly like free; there is no silent default hook.
2. Truncation: the hook receives exactly the slot's object_size bytes.
3. Wrapping: identical to the free path (generation advance, u64 counter bounded by capacity).
4. Error codes: InvalidSlot, SlotNotLive, StaleHandle exactly as free, before the hook runs.
