# civ-acpi test_madt_rejects_entry_defects

Function ID: CS-d54 (domain CS)

## Tier 1: Beginner

Feeds the walk one hostile entry at a time: a length below the two-byte header, a length past the table end, a known type at the wrong exact length, a misaligned I/O-APIC address, and a trailing byte too few for a header; then breaks the fixed fields (zero local-APIC address, short declared length, wrong signature, truncated slice, corrupted checksum, zero revision) and an undersized backing. Every mutation must produce its exact named error.

## Tier 2: Silicon Reality

O(1) test runtime: each entry-defect arm runs through one shared single-entry harness (build, parse, walk) so each assertion is one mutation away from a known-good baseline; the fixed-field arms parse directly. The trailing-byte arm re-fixes the declared length to a non-multiple of the entry header so the walk ends mid-entry.

## Silent Failure Checklist

1. Fallbacks: none; a malformed entry never yields a partial decode.
2. Truncation: the trailing-byte and truncated-slice arms are the scenario's targets.
3. Wrapping: the checksum corruption uses a wrapping increment.
4. Error codes: BadLength, EntryOverrun, BadAlignment, BackingTooSmall, ZeroAddress, BadSignature, TruncatedHeader, ChecksumFailed, BadRevision asserted by exact equality.
