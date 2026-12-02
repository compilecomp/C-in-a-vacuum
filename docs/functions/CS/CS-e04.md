# civ-boot proof_page_plan_wx_and_overlap

Function ID: CS-e04 (domain CS)

## Tier 1: Beginner

Machine-checked claim over three mapping intents whose addresses come from a five-value menu (two canonical pages, a misaligned start, the canonical hole, the highest page), lengths from an empty/one/two-page menu, identity physical addresses, and fully symbolic permissions: the build never crashes and succeeds exactly when every intent is canonical, aligned, range-canonical, and not write-and-execute, and no pair overlaps; on success the mapping count, the total page sum, and the declaration-order accessors are exact.

## Tier 2: Silicon Reality

Bounded model: three symbolic intents over the declared menus with five independent per-intent and per-pair predicates recomputed in the harness (canonicality by shift-compare, range law in u128, overlap with the empty-range guard); unwind bound twenty-five. Proof-time only, cfg-gated.

## Silent Failure Checklist

1. Fallbacks: none claimed; the iff is exact.
2. Truncation: not applicable (field data, not bytes).
3. Wrapping: the range and overlap oracles widen to u128 so the domain-top and hole boundaries are decided exactly.
4. Error codes: MapNotCanonical, MapNotAligned, WxViolation, and MapOverlap are pinned collectively by the exact acceptance iff; the unit matrix pins each variant individually.
