# civ-boot test_program_headers_reject_types_sizes_and_addresses

Function ID: CS-d09 (domain CS)

## Tier 1: Beginner

Feeds the program-header walk one hostile entry at a time: a foreign type, a file size above the memory size, a file extent starting past the image and one at the top of the address domain, an all-null table with no loadable segment, a non-canonical load address, and a misaligned load address; every mutation must produce its exact named error. A mixed null-then-load table must validate and expose its exact segment geometry and accessors.

## Tier 2: Silicon Reality

O(1) test runtime: seven image constructions and eight validations; the file-extent arms keep every other field valid so the containment arm is the only defect, and the happy-path arm pins the skip-null resolution order (load_segment(0) resolves the single loadable entry, load_segment(1) is None).

## Silent Failure Checklist

1. Fallbacks: none; a hostile entry never yields a partial view.
2. Truncation: the beyond-image file extents are the scenario's targets.
3. Wrapping: the u64-max file-offset arm probes the checked file-extent arithmetic.
4. Error codes: BadSegmentType, FileszExceedsMemsz, SegmentNotInImage, NoLoadSegments, VaddrNotCanonical, VaddrNotAligned asserted by exact equality.
