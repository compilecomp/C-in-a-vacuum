# civ-pci test_bar_decode_rejects_misaligned_truncated_and_overflow

Function ID: CS-d91 (domain CS)

## Tier 1: Beginner

Feeds the window decode its three defect classes — a base with junk in its low bits, a 32-bit window that crosses the four-gigabyte space, and a 64-bit window whose end is not a representable number — then accepts an aligned one-gigabyte 32-bit window, an aligned 64-bit window, a prefetchable window whose flag bit must stay out of the base, and an I/O window.

## Tier 2: Silicon Reality

O(1) test runtime: seven decode calls with field-level assertions on base, size, end, kind, and the prefetchable flag; the prefetch arm asserts the masked base against the precomputed constant so a flag-bit leak into the address would fail the scenario.

## Silent Failure Checklist

1. Fallbacks: none; every defect is its typed rejection and no window is returned with it.
2. Truncation: not exercised here (the list-pairing scenario owns that arm).
3. Wrapping: the 64-bit end arithmetic is pinned at the unrepresentable extreme (the overflow rejection instead of a wrap).
4. Error codes: MisalignedBar, Bar32BeyondDecode, BarWindowOverflow asserted by exact equality.
