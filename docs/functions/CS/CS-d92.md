# civ-pci test_bar_list_pairing_and_slot_limit

Function ID: CS-d92 (domain CS)

## Tier 1: Beginner

The pairing scenario: a 64-bit window spanning two slots decodes once (the upper slot holds no window of its own) while a following 32-bit slot decodes normally; then the three list-level rejections — a 64-bit window at the last slot, a list longer than the header's window area, and a zero probe answer inside a list (the documented strictness: the caller filters unimplemented windows before probing, the decode never skips them).

## Tier 2: Silicon Reality

O(1) test runtime: four list decodes with count, per-slot region, and out-of-range-slot assertions; the seven-slot list exercises the slot bound at its edge and the pair advance is asserted through the count and the empty upper slot.

## Silent Failure Checklist

1. Fallbacks: none; the strict zero-answer policy is asserted as a rejection rather than a skip.
2. Truncation: the truncated pair at both positions (first slot and last slot) is the scenario's target.
3. Wrapping: the two-slot advance is asserted through the count and slot occupancy.
4. Error codes: Bar64Truncated, BadOffset, BarSizeZero asserted by exact equality.
