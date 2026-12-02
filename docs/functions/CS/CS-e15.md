# civ-pci proof_registry_bdf_unique

Function ID: CS-e15 (domain CS)

## Tier 1: Beginner

Machine-checked claim over a bounded insert sequence with fully symbolic addresses: the first insert always succeeds and advances the length by exactly one; a second insert succeeds exactly when its address differs and is the typed duplicate rejection otherwise (length unchanged); a forced duplicate of the first is always rejected; the final length is exactly the distinct-address count; and the lookups reflect exactly what was inserted.

## Tier 2: Silicon Reality

Bounded model: a three-slot backing with symbolic addresses constrained to the validated ranges (device at most thirty-one, function at most seven), fixed identity constants, and length and lookup assertions after every operation; unwind bound twenty-eight.

## Silent Failure Checklist

1. Fallbacks: none claimed; every outcome is a typed rejection or an exact insert.
2. Truncation: the out-of-range address arms are covered by the unit matrix (the address constructor's rejections), not this model.
3. Wrapping: none reachable; the length is compared, not computed with.
4. Error codes: DuplicateDevice pinned by exact equality; the capacity arm is unit-pinned.
