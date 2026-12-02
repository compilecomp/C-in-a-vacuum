# civ-boot proof_boot_info_regions_valid

Function ID: CS-e05 (domain CS)

## Tier 1: Beginner

Machine-checked claim over two symbolic firmware regions (bases from a zero/two-page/domain-top menu, lengths from an empty/one/two-page menu, fully symbolic kind bytes) and a fully symbolic entry: the handoff never crashes and succeeds exactly when the entry is nonzero, both regions avoid base-plus-length overflow, both tags are classified, and the two usable regions do not overlap; every rejection equals exactly the first failing check in the documented order, and on success the entry, count, records, usable count, and usable byte sum are exact.

## Tier 2: Silicon Reality

Bounded model: two symbolic records over the declared menus with the first-failure oracle recomputed as an ordered chain of independent predicates (checked-add overflow, tag classification, usable-tag equality, u128 overlap); unwind bound twenty-five. Proof-time only, cfg-gated.

## Silent Failure Checklist

1. Fallbacks: none claimed; the classification is asserted variant-exact, not just an error.
2. Truncation: the empty-list arm is outside the two-region model and covered by the unit matrix.
3. Wrapping: the overflow oracle mirrors the checked u64 add; the overlap oracle widens to u128.
4. Error codes: ZeroEntry, RegionOverflow, UnknownRegionKind, and RegionOverlap are pinned by the exact first-failure oracle.
