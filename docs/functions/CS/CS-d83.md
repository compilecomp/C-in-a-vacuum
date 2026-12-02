# civ-pci decode_bar

Function ID: CS-d83 (domain CS)

## Tier 1: Beginner

Produces one fully validated address window from its register pair and probe pair: the size computation above, the base with its flag bits masked off, and then the window checks in order — a 32-bit memory window must fit below the four-gigabyte space, a 64-bit window's end must be a representable number, and the base must be exactly aligned to the size. The space checks run before the alignment check so a value that is both misaligned and beyond its space is classified by the more fundamental defect. Nothing is constructed on rejection.

## Tier 2: Silicon Reality

O(1): the size computation plus one mask, one shift, and one OR for the base, one comparison (or one checked add) for the space bound, and one modulo for the alignment; constant memory, no allocation. For hardware-legal aligned values the space checks are pure defense in depth (an aligned 32-bit window cannot exceed its space by construction).

## Silent Failure Checklist

1. Fallbacks: none; every rejection is typed and no window is returned with it.
2. Truncation: the 64-bit kind's upper dwords arrive from the pairing layer, which rejects a missing pair before this runs.
3. Wrapping: the 64-bit end is a checked add that rejects with the overflow error instead of wrapping; the 32-bit comparison is plain because both operands are representable by construction.
4. Error codes: BarSizeZero and BarNotPowerOfTwo (from the size computation), Bar32BeyondDecode, BarWindowOverflow, MisalignedBar, in that order.
