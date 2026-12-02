# civ-boot test_relocation_applies_wrapping_delta_in_order

Function ID: CS-d13 (domain CS)

## Tier 1: Beginner

Pins the write itself: an empty batch writes nothing; a delta and addend chosen to wrap the u64 domain must store an exact zero-filled slot; two entries sharing one target must let the later entry win; two distinct targets must both be written with their own addends; and a zero delta must store the addend unchanged.

## Tier 2: Silicon Reality

O(1) test runtime: one image construction, four batch applications, and byte assertions at the slot boundaries; the wrap arm chooses delta and addend so their sum is exactly u64::MAX plus two (wrapping to one, whose low byte is pinned), exercising the wrapping add at the domain top.

## Silent Failure Checklist

1. Fallbacks: none; every write is asserted byte-exactly.
2. Truncation: not exercised here (the rejection scenario owns that arm).
3. Wrapping: the wrap arm is the scenario's target: the stored value is the documented wrapping sum.
4. Error codes: none expected; any error fails the scenario.
