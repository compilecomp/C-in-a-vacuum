# test_capacity_exhaustion_transactional

Function ID: CS-c99 (domain CS)

## Tier 1: Beginner

Checks the full-slot rules: the fourth timer sharing a slot is accepted, the fifth is refused with the whole wheel unchanged; the same holds at the coarser 64-tick level. And a separate rule: calling the tick with a too-small results buffer is refused before the tick advances, so the tick counter does not move on the rejection.

## Tier 2: Silicon Reality

Two capacity arms: four same-deadline level-zero schedules fill one slot ring exactly (the accepted count is asserted), the fifth fails with WheelFull against a full-state snapshot (byte-identical: no identifier mint, no generation bump, no counter drift); then four level-one schedules in the 65..=68 band fill that ring and the fifth at 69 fails identically - the capacity bound is per slot ring at every level, not just level zero. The output-buffer arm asserts the OutputTooSmall rejection leaves current_tick unchanged and that the following correctly-sized call advances it by exactly one, pinning the transactional ordering of the two tick preconditions (checked before any mutation, including the tick advance). Snapshots are owned host-side copies of the full state (about 3 KiB including all 1024 generations); the code under test stays allocation-free. The capacity-bound symbolic form is part of harness CS-b46's ring-length invariant.

## Silent Failure Checklist

1. Fallbacks: none; the fifth timer is refused, never silently overwritten into the ring or diverted to another slot.
2. Truncation: none; the accepted count is exactly SLOT_RING and the buffer bound is exactly FIRE_CAPACITY.
3. Wrapping: none exercised; counters saturate by construction.
4. Error codes: WheelFull at both levels and OutputTooSmall on the undersized buffer, each with byte-identical state (the tick counter asserted unmoved on the buffer rejection).
