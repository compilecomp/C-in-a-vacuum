# test_la57_boundary_and_cr4_matrix

Function ID: MEM-c13 (domain MEM)

## Tier 1: Beginner

Unit and property test: pins the 57-bit canonicality boundaries (the low-half ceiling, the bit-56 crossover, the upper-half floor and ceiling, and non-canonical tails), the partition property (48-bit canonical implies 57-bit canonical, with a strict difference class), the CR4 mode-detection matrix (the impossible LA57-without-PAE image, pass-through of uninterpreted bits, both detection results), and the per-mode refusal dispatch of both space modes at all three granularities.

## Tier 2: Silicon Reality

Every boundary is a named constant, so the matrix covers 0, the ceiling, the crossover, the floor, and u64::MAX of the 57-bit rule, plus the 48-bit-only difference class. The CR4 family covers the zero image, PAE alone, LA57 alone, both bits, noise bits, and the all-ones image. The dispatch family maps the same 57-bit-noncanonical address into a 5-level space (NonCanonical57) and a 4-level space (NonCanonical) and confirms a 5-level space accepts both canonical halves. Adversarial-dominant per the reality curve; no fuzzing (deferred to ticket CEP-90).

## Silent Failure Checklist

1. Fallbacks: n/a; test artifact.
2. Truncation: the crossover and ceiling constants are exact bit patterns, not derived values.
3. Wrapping: u64::MAX is the extreme input of the upper-half family.
4. Error codes: NonCanonical57, NonCanonical, and InvalidArgument classifications are pinned by name.
