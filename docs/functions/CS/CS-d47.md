# civ-acpi test_rsdp_accepts_both_revisions

Function ID: CS-d47 (domain CS)

## Tier 1: Beginner

The one middle scenario: builds two well-formed root-pointer images, one per revision form, and checks both are accepted with exactly the revision and addresses that were encoded. This pins the known-good baseline the adversarial scenarios mutate.

## Tier 2: Silicon Reality

O(1) test runtime: two checksum-correct image constructions plus two parses and eight scalar assertions; no loops beyond the builders' fixed passes. Test-side Vec allocation only; the code under test allocates nothing.

## Silent Failure Checklist

1. Fallbacks: none under test; acceptance is asserted, not assumed.
2. Truncation: not exercised here (the rejection scenarios own that arm).
3. Wrapping: the builders fix checksums through the crate's own negation arithmetic, so the baseline is exactly checksum-correct.
4. Error codes: none expected; any error fails the scenario.
