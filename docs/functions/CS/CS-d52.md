# civ-acpi test_table_dir_rejects_zero_entry_and_small_backing

Function ID: CS-d52 (domain CS)

## Tier 1: Beginner

Places a zero table address at the first and at the second entry position (both must be rejected), and hands a two-entry directory a one-slot output array (which must be refused before anything is written). This pins the null-table defense and the caller-backing contract.

## Tier 2: Silicon Reality

O(1) test runtime: three checksum-correct constructions and three parses; the zero-entry images remain checksum-correct, so each rejection isolates the zero-address or capacity arm exactly.

## Silent Failure Checklist

1. Fallbacks: none; a zero entry never silently maps to a null table.
2. Truncation: not exercised here.
3. Wrapping: none exercised.
4. Error codes: ZeroAddress (both positions), BackingTooSmall asserted by exact equality.
