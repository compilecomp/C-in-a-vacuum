# civ-syscall proof_pointer_length_validation_exact

Function ID: CS-e32 (domain CS)

## Tier 1: Beginner

Machine-checked claim over bounded symbolic (pointer, length) pairs around the address-space boundaries: the pair is accepted exactly when the pointer is inside the user window, aligned, the length nonzero, and the sum neither wraps nor leaves the user window; every other pair classifies to exactly the documented rejection arm. A separately coded reference classification is asserted equal, so the equality is real evidence.

## Tier 2: Silicon Reality

Bounded model: pointers are offsets of at most sixteen from five boundary anchors (user bottom, user top from inside, the canonical hole, the kernel base, the 64-bit maximum) and lengths are small or near-maximum (the wrap arm); unwind 12; the deeper interior window is unit-pinned.

## Silent Failure Checklist

1. Fallbacks: none claimed; acceptance and all five rejection arms are pinned exactly.
1. Truncation: none; the end sum is compared against the window top.
1. Wrapping: the 64-bit wrap arm is inside the model via near-maximum lengths and pins to the BadLength class.
1. Error codes: BadPointer, NonCanonical, BadLength, BadAlignment, each pinned by reference equality.
