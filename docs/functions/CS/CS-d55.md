# civ-acpi test_fadt_validates_minimal_fields

Function ID: CS-d55 (domain CS)

## Tier 1: Beginner

Builds a well-formed feature table with a claimed reset register and checks every field decodes exactly; then exercises each rejection: a zero primary event block, the short old form, a reset claim the declared length cannot carry, a wrong signature, a corrupted checksum, a truncated slice, and a zero revision.

## Tier 2: Silicon Reality

O(1) test runtime: nine image constructions (the extended one resizes to the reset-register end and re-fixes length and checksum) and nine parses with exact-equality assertions. The old-form arm re-fixes the checksum over the shorter window so the insufficiency arm is the only defect.

## Silent Failure Checklist

1. Fallbacks: none; an absent secondary event block is asserted as a legitimate zero, not a fallback.
2. Truncation: the short old form, the reset-claim, and the truncated slice are the scenario's targets.
3. Wrapping: the checksum corruption uses a wrapping increment.
4. Error codes: ZeroAddress, BadLength (two classes), BadSignature, ChecksumFailed, TruncatedHeader, BadRevision asserted by exact equality.
