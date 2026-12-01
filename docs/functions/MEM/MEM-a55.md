# SlotHandle::pack

Function ID: MEM-a55 (domain MEM)

## Tier 1: Beginner

Packs a slot index and a generation into the opaque u64 handle encoding.

## Tier 2: Silicon Reality

O(1): one shift and one OR. This is the only place the encoding is defined, so forging a live handle requires the whole u64 (a currently-live index and its current generation together), which is the TM-3 residual documented alongside the 2^32 wrap. Slot indices are bounded by the configuration's u32 ceiling, so the shift cannot overlap the index bits.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: the u32 index and generation each occupy their own 32-bit half; the configuration ceiling prevents overlap.
3. Wrapping: the OR composes fields; no arithmetic wrapping is reachable.
4. Error codes: none; total function. Encoding round trips are pinned by test_free_refuses_forged_and_stale_handles.
