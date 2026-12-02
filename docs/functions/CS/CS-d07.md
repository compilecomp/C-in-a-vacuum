# civ-boot BootInfo::new

Function ID: CS-d07 (domain CS)

## Tier 1: Beginner

Validates the firmware memory map and the entry point before the kernel consumes them: the region list must be nonempty, the entry must be nonzero, every region's base plus length must be representable, every kind tag byte must be one of the five classified kinds, and no two usable (free) regions may overlap, so free memory is never double-counted. Non-usable regions may legitimately cover usable or each other. The first failing check's error is returned and nothing is built.

## Tier 2: Silicon Reality

O(r) structural checks plus O(r^2) usable-pair comparisons (disclosed quadratic scan): the overflow check is one checked u64 add per region, the tag classification one five-arm match, and the usable intersection widens endpoints to u128 so the comparison is total. No allocation, no mutation of the caller's list, the view borrows the validated regions and the entry.

## Silent Failure Checklist

1. Fallbacks: none; a rejected memory map yields no handoff and no region data.
2. Truncation: not applicable (records arrive as fields, not bytes); an empty list fails closed as EmptyMemoryMap.
3. Wrapping: the base-plus-length check is checked u64 arithmetic; a region whose end wraps the domain fails closed as RegionOverflow instead of aliasing a small overlap.
4. Error codes: EmptyMemoryMap, ZeroEntry, RegionOverflow, UnknownRegionKind, RegionOverlap, in the documented order.
