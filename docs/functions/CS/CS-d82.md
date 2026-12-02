# civ-pci bar_size

Function ID: CS-d82 (domain CS)

## Tier 1: Beginner

Turns the address-window size probe's read-back into the window's true size. A device answers the probe with every usable address bit clear, so the size is the complement of that answer plus one. A read-back with no usable bits means size zero (a typed rejection), and an answer whose complement has more than one bit set is not a legal size (another typed rejection). Every window kind (I/O, 32-bit memory, 64-bit memory) goes through the same arithmetic with its own mask.

## Tier 2: Silicon Reality

O(1): one mask per kind (the 64-bit kind shifts and ORs the upper dword first), a nonzero test, a complement, an increment, and a one-bit-set test through size AND (size minus one); the masked-zero test before the complement makes the increment's carry-out unreachable. Pinned exact over the full read-back domain by the Kani harness CS-e12.

## Silent Failure Checklist

1. Fallbacks: none; both defect classes are typed rejections and no size value is returned with them.
2. Truncation: the 64-bit kind consumes the paired slot's dword; a missing pair is rejected one layer up in the list decode with the truncated-pair error.
3. Wrapping: the complement-plus-one is carry-out-free by construction (nonzero masked input); the one-bit test uses a wrapping subtraction as a mask, not as arithmetic.
4. Error codes: BarSizeZero, BarNotPowerOfTwo.
