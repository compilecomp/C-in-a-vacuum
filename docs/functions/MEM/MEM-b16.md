# proof_cr4_mode_detection_total

Function ID: MEM-b16 (domain MEM)

## Tier 1: Beginner

Kani proof harness: the CR4 mode detection is total and fail-closed. For every symbolic u64 CR4 image, from_cr4 refuses exactly the structurally impossible LA57-set PAE-clear combination with InvalidArgument, and every other image selects the mode from_la57 would; no input panics.

## Tier 2: Silicon Reality

Symbolic execution over the full u64 CR4-image space with the two named bits interpreted and all other bits uninterpreted; unwind bound 40. Registered in verification/proof-registry.json as MEM-b16; result UNVERIFIED (registered; pending the central run). The property is the fail-closed-construction invariant for the mode boundary: a forged or truncated register read cannot silently select 5-level walks over 4-level tables; the register read itself is port scope and is not modeled.

## Silent Failure Checklist

1. Fallbacks: n/a; proof artifact (assertions, not error propagation).
2. Truncation: the image is a full u64; only the two named bits are read.
3. Wrapping: bit tests only.
4. Error codes: the harness pins InvalidArgument as reserved for the impossible combination.
