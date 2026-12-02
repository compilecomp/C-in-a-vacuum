# civ-pci test_bar_size_rejects_zero_and_non_power_two

Function ID: CS-d90 (domain CS)

## Tier 1: Beginner

Feeds the size decode every defect class at every window kind: a zero answer, a flag-bits-only answer, and garbage answers whose complements are not powers of two (all typed rejections), then the exact accepted sizes including a sixteen-byte I/O window, a four-kilobyte memory window, a four-gigabyte 64-bit window, and a one-megabyte 64-bit window; the kind classifier is pinned at all three type codes.

## Tier 2: Silicon Reality

O(1) test runtime: thirteen decode calls with exact-equality assertions; the 64-bit arms pair a high dword with the low read-back so the shift-and-OR arithmetic is exercised at its extremes (including the all-ones high dword).

## Silent Failure Checklist

1. Fallbacks: none; every defect lands in its typed rejection.
2. Truncation: not exercised here (the list-pairing scenario owns that arm).
3. Wrapping: the complement-plus-one arithmetic is pinned at its extremes; the one-bit test's wrapping subtraction is the same arithmetic the decoder uses.
4. Error codes: BarSizeZero, BarNotPowerOfTwo asserted by exact equality.
