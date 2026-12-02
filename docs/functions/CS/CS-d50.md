# civ-acpi test_table_dir_accepts_exact_counts

Function ID: CS-d50 (domain CS)

## Tier 1: Beginner

Builds well-formed table-of-contents images: a two-entry new-form directory, a two-entry old-form directory (checking the narrow entries widen exactly), and a header-only directory with zero entries. The exact entry count and every address must survive the round trip.

## Tier 2: Silicon Reality

O(1) test runtime: three checksum-correct image constructions and three parses with backing assertions; the entry writers loop twice at most. Zero-extension of the old-form entries is asserted by scalar equality against the widened values.

## Silent Failure Checklist

1. Fallbacks: none under test; counts and addresses are asserted exactly.
2. Truncation: not exercised here.
3. Wrapping: none exercised.
4. Error codes: none expected; any error fails the scenario.
