# proof_label_dominance_exact

Function ID: CS-e42 (domain CS)

## Tier 1: Beginner

The bounded proof that the compound order is exact: over the full symbolic u8 pair space the label constructor accepts exactly the in-lattice pairs and typed-rejects the rest without panicking, and over the masked pairs dominance equals the exact compound comparison (confidentiality at or above AND integrity at or above) with mutual dominance only on equal labels and reflexivity throughout.

## Tier 2: Silicon Reality

Kani bounded model: four symbolic u8 ordinals, one constructor call per raw pair (the typed-rejection check), one masked pair through the order; unwind ten; CBMC covers the full u8 pair space for the gate and the masked space for the order.

## Silent Failure Checklist

1. Fallbacks: none; out-of-lattice ordinals never silently clamp.
2. Truncation: the order is checked over the masked lattice, which the masking reaches exhaustively.
3. Wrapping: none; comparisons only.
4. Error codes: LabelOutOfRange is asserted as the exact rejection arm over the full raw space.
