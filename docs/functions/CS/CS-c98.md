# test_cancel_fail_closed_and_generation_reuse

Function ID: CS-c98 (domain CS)

## Tier 1: Beginner

Checks cancellation against hostile ids: an id with an out-of-range position is refused, an id that names nothing is refused, and the wheel is byte-identical after each refusal. A live id cancels; the cancelled timer never fires; a timer that has already cascaded to another slot still cancels by its original id; and after a slot is reused by a new timer, the old id keeps failing while the new timer fires on time.

## Tier 2: Silicon Reality

The forged id is built with a position component one past the backing (WHEEL_POSITIONS << 16), pinning the InvalidTimerId bounds arm; the stale arms cover the empty wheel (TimerNotFound for an arbitrary small id) and the id-plus-one of a live timer (no near-miss acceptance). Full-state snapshots prove both rejections byte-identical (no generation bump, no counter change). The moved-timer arm schedules at 64 + 5, drives past the level-one boundary at tick 65 so the entry has cascaded down a level, and cancels by the original identifier - the resolution is by the identifier field of live entries, not the packed home position, which is what makes the id stable across moves. The reuse arm schedules a replacement in the vacated window, asserts the minted identifier differs (the generation bump), asserts the replacement's exactly-once exact-deadline fire, and asserts both stale ids (the expired original and the cancelled moved one) still fail closed. The symbolic form over arbitrary u64 ids is harness CS-b45.

## Silent Failure Checklist

1. Fallbacks: none; every id path resolves or fails with a typed error; the snapshot proves no half-applied removal.
2. Truncation: none; ids are compared as whole u64 values.
3. Wrapping: the generation bump wraps at u16 by documented design; the 65536-vacancy residual is recorded in the crate docs, not silently assumed away.
4. Error codes: InvalidTimerId for the forged position, TimerNotFound for absent and stale ids; both leave the wheel byte-identical.
