# civ-acpi proof_checksum_total

Function ID: CS-e06 (domain CS)

## Tier 1: Beginner

Machine-checked claim over every byte pattern up to eight bytes long: the checksum validation never crashes, accepts exactly when the bytes sum to zero (wrapping, as a byte does), and the fixup value the crate computes always completes a zero sum. The reference sum is recomputed independently inside the proof so the claim is not circular.

## Tier 2: Silicon Reality

Bounded model: one symbolic eight-byte array with a symbolic length, two accumulation loops of at most eight iterations, and three assertions; unwind bound sixteen. Proof-time only, excluded from all non-Kani builds by the cfg gate.

## Silent Failure Checklist

1. Fallbacks: none claimed or needed; totality is the property.
2. Truncation: the zero-length slice is inside the symbolic length range.
3. Wrapping: wrapping u8 addition is the claimed arithmetic; the harness recomputes it independently.
4. Error codes: the Ok-iff-zero-sum equivalence is the exact classification claim.
