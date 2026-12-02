# civ-boot test_header_rejects_short_image_and_identity_faults

Function ID: CS-d08 (domain CS)

## Tier 1: Beginner

Feeds the header gate one hostile image at a time: an image one byte too short, a corrupted magic byte, a wrong class, a wrong byte order, a wrong type, a wrong machine, a zero entry, a zero program-header count, and a table offset both just past the image and at the top of the address domain; every mutation must produce its exact named error. A well-formed header round-trips its entry, table offset, and count.

## Tier 2: Silicon Reality

O(1) test runtime: ten image constructions and eleven parse attempts with exact-equality assertions against the error enum; each mutation isolates exactly one defect so the classification order is unambiguous, and the overflow-arm table offset is the deepest containment probe.

## Silent Failure Checklist

1. Fallbacks: none; every mutation must classify or the scenario fails.
2. Truncation: the one-byte-short image is the scenario's target.
3. Wrapping: the u64-max table-offset arm probes the checked arithmetic's overflow path.
4. Error codes: HeaderOutOfBounds, BadMagic, BadClass, BadEndian, BadType, BadMachine, ZeroEntry, NoProgramHeaders, PhdrOutOfBounds asserted by exact equality.
