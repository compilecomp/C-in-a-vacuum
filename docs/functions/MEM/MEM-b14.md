# proof_mode_canonical_dispatch_total

Function ID: MEM-b14 (domain MEM)

## Tier 1: Beginner

Kani proof harness: the mode is the single authority on which canonicality rule applies. For every symbolic u64 and both modes selected by a symbolic detection result, the per-mode dispatch returns exactly the mode's width rule, and when it refuses, the typed error names the mode's own class (NonCanonical57 for Five, NonCanonical for Four); no input panics.

## Tier 2: Silicon Reality

Symbolic execution over the full u64 space with a symbolic boolean selecting the mode through from_la57; unwind bound 40. Registered in verification/proof-registry.json as MEM-b14; result UNVERIFIED (registered; pending the central run). The property is the dispatch-agreement form of the fail-closed address invariant: a dispatch that disagreed with the width rule would let a 5-level space accept a 57-bit-noncanonical address or a 4-level space refuse with the wrong typed error.

## Silent Failure Checklist

1. Fallbacks: n/a; proof artifact (assertions, not error propagation).
2. Truncation: the expected class is computed per mode in the harness, so a dispatch-table defect fails the equality.
3. Wrapping: the full symbolic u64 space is exercised.
4. Error codes: the harness pins NonCanonical57 and NonCanonical as the mode-specific refusal classes.
