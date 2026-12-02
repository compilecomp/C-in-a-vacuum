# civ-acpi parse_sdt_header

Function ID: CS-d41 (domain CS)

## Tier 1: Beginner

Checks the fixed 36-byte header every ACPI table starts with: the four-character name, the declared total length, the revision, and the checksum that must make the whole table sum to zero. Returns the length and revision, or a named error saying exactly which check failed, in a fixed order: slice too short, wrong name, length below the header, length beyond the bytes actually given, revision zero, checksum mismatch. No table body is trusted until this gate passes.

## Tier 2: Silicon Reality

O(declared length): one comparison chain of six branches plus one linear checksum pass over exactly the declared window; the two length bounds are checked before the checksum slice is taken, so an overlong declared length can never drive an out-of-bounds read. Constant memory, no allocation, one bounds-checked u32 read for the length and two single-byte loads.

## Silent Failure Checklist

1. Fallbacks: none; every rejection is a typed error and no default field value is ever returned.
2. Truncation: a slice shorter than the fixed header fails closed as TruncatedHeader before any field is read.
3. Wrapping: none in this function; the checksum pass it calls uses wrapping u8 addition by contract.
4. Error codes: TruncatedHeader, BadSignature, BadLength (twice: minimum and beyond-slice), BadRevision, ChecksumFailed, in that fixed order.
