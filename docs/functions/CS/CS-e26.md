# proof_superblock_validation_fail_closed

Function ID: CS-e26 (domain CS)

## Tier 1: Beginner

A machine-checked argument that the superblock parser is safe on every input: over every possible 28-byte image and every shorter slice up to 512 bytes, the parser never crashes, accepts exactly when every documented condition holds (a reference classifier built from the documented check order decides), and reports exactly the first failing check otherwise.

## Tier 2: Silicon Reality

Kani bounded model check: a 512-byte symbolic backing with a symbolic used length, the full symbolic image space, and an independent reference classifier sharing no code with the parser; the 24-byte checksum loop is fully unwound; unwind 64; proof-time only, excluded from kernel builds by cfg(kani).

## Silent Failure Checklist

1. Fallbacks: none; acceptance and every rejection arm are asserted exact against the classifier.
2. Truncation: the symbolic length range includes every truncated case up to the 512-byte bound.
3. Wrapping: the total-size comparison runs in u64 inside both the parser and the classifier.
4. Error codes: BackingTooSmall, BadMagic, BadVersion, BadChecksum, GeometryInconsistent asserted in the documented first-failure order.
