# civ-pci proof_bar_size_decode_exact

Function ID: CS-e12 (domain CS)

## Tier 1: Beginner

Machine-checked claim over the complete read-back space for a 32-bit memory window: the decode never crashes and is exact — a masked read-back of zero is the zero-size rejection, a complement that is not a power of two is the power rejection, and otherwise the returned size is exactly the independent complement-plus-one, nonzero and a power of two.

## Tier 2: Silicon Reality

Bounded model: one fully symbolic u32 with the upper dword fixed at zero, an independent complement-plus-one recomputation, and per-class assertions; unwind bound ten. The domain is finite and fully covered.

## Silent Failure Checklist

1. Fallbacks: none claimed; every outcome is a typed rejection or the exact size.
2. Truncation: the 64-bit pairing arms are covered by the unit matrix, not this model.
3. Wrapping: the reference complement uses wrapping arithmetic and the one-bit tests use wrapping subtraction as a mask, mirroring the decoder's arithmetic.
4. Error codes: BarSizeZero, BarNotPowerOfTwo pinned by exact equality per class.
