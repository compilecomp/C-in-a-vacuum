# civ-boot ElfImage::new

Function ID: CS-d02 (domain CS)

## Tier 1: Beginner

Validates the whole program-header table after the header gate: every entry must be a loadable or null type, a loadable segment's file bytes must fit inside the image and its file size must not exceed its memory size, its load address must be a canonical address on a page boundary, and at least one loadable segment must exist. The first failing check's error is returned and no validated view is built.

## Tier 2: Silicon Reality

O(phnum) with O(1) work per header: one type dispatch, one size-order compare, one checked file-extent containment, one canonicality shift-compare, and one modulo for page alignment per loadable entry; the walk runs over the header-proven table so every field read is in-bounds by construction. Constant memory, no allocation, the load counter is the only mutable state.

## Silent Failure Checklist

1. Fallbacks: none; a rejected image yields no view and no field values.
2. Truncation: the header parse proved the table contained before the walk, so no program-header read can cross the image end; an uncontained table never reaches this function.
3. Wrapping: the file-extent end uses checked u64 arithmetic and rejects on overflow; the table walk offset is a checked add under the proven containment.
4. Error codes: the header errors plus BadSegmentType, FileszExceedsMemsz, SegmentNotInImage, VaddrNotCanonical, VaddrNotAligned, NoLoadSegments, in the documented per-entry order.
