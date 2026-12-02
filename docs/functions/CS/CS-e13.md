# civ-pci proof_bridge_window_containment

Function ID: CS-e13 (domain CS)

## Tier 1: Beginner

Machine-checked claim over the complete bus-number triple space: the triple validation never crashes and accepts exactly when the primary is below the secondary and the secondary is at or below the subordinate; every other triple is the typed window rejection.

## Tier 2: Silicon Reality

Bounded model: three fully symbolic u8 values with an independent comparison recomputation and directional assertions; unwind bound eight. The domain is finite and fully covered.

## Silent Failure Checklist

1. Fallbacks: none claimed; the iff is exact.
2. Truncation: not applicable; the domain is the complete triple space.
3. Wrapping: none exercised; the predicate is two order comparisons.
4. Error codes: BridgeWindowInvalid pinned by exact equality on the invalid side.
