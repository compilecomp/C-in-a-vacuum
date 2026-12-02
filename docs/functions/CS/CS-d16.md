# civ-boot test_boot_info_rejects_empty_entry_overflow_kind_and_usable_overlap

Function ID: CS-d16 (domain CS)

## Tier 1: Beginner

Attacks the handoff gate: an empty region list, a zero entry, a region whose base plus length wraps the address domain, an unclassified tag at the bottom and just past the top of the classified set, two overlapping usable regions, and first-failure ordering probes (overflow before classification, entry before everything) must each produce the exact named error, while a usable region covered by a reserved region stays valid.

## Tier 2: Silicon Reality

O(1) test runtime: nine region lists and ten handoff attempts with exact-equality assertions; the ordering arms deliberately stack two defects so only the documented check order can produce the observed error, and the covering arm pins that only usable-usable overlap is rejected.

## Silent Failure Checklist

1. Fallbacks: none; a rejected map yields no handoff.
2. Truncation: the empty list is the scenario's target.
3. Wrapping: the u64-max base probes the checked base-plus-length arithmetic.
4. Error codes: EmptyMemoryMap, ZeroEntry, RegionOverflow, UnknownRegionKind, RegionOverlap asserted by exact equality including the ordering arms.
