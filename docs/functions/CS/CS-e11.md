# civ-pci proof_presence_classification_total

Function ID: CS-e11 (domain CS)

## Tier 1: Beginner

Machine-checked claim over the complete maker-number space: the classification never crashes and is exactly the all-ones predicate — a number classifies absent exactly when it equals the all-ones value and present otherwise, with no third outcome.

## Tier 2: Silicon Reality

Bounded model: one fully symbolic u16 and two assertions; unwind bound eight. The domain is finite and fully covered (no sampling). Proof-time only, excluded from all non-Kani builds by the cfg gate.

## Silent Failure Checklist

1. Fallbacks: none claimed; the iff is exact.
2. Truncation: not applicable; the domain is the complete u16 space.
3. Wrapping: none exercised; the predicate is an equality.
4. Error codes: the absence equivalence is the exact classification claim.
