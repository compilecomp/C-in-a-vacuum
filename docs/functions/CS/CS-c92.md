# test_fresh_wheel_empty_and_backing_validated

Function ID: CS-c92 (domain CS)

## Tier 1: Beginner

Checks the wheel's starting state: building it on memory of the wrong size (empty, too small, too big) is refused; a correctly built wheel starts with no timers, no deadline, every level empty, the tick at zero, and an empty first tick; and giving the tick a too-small results buffer is refused. Also pins the exact text of every error message the module can print.

## Tier 2: Silicon Reality

Three constructor rejections (len 0, len 1, len 1025 against the required 1024) pin the exact-length validation of the caller-supplied backing; the empty-wheel witness (next_deadline None, timer_count 0, per-level zeros via the untrusted-level accessor, overflow_drops 0, current_tick 0) pins the fresh-state contract the first on_tick (Ok(0)) then advances by exactly one; the undersized buffer (SLOT_RING - 1 records, one below FIRE_CAPACITY) is rejected transactionally with the tick advancing only on the accepted call. The ten Display strings are compared verbatim (longest 43 bytes), keeping the allocation-free fixed diagnostics from drifting (standards Law 8) - a changed message fails the test rather than silently redefining an error class. Host-target scaffolding only: the backing is leaked test memory standing in for kernel-owned wheel storage; the code under test stays allocation-free.

## Silent Failure Checklist

1. Fallbacks: none; a wrong backing is refused whole and the empty state is asserted field by field, not defaulted.
2. Truncation: none; lengths and counters are compared exactly (1025, not "big enough").
3. Wrapping: none exercised; the tick advance is asserted at one.
4. Error codes: InvalidArgument for all three backing lengths, OutputTooSmall for the undersized buffer; anything else fails the test.
