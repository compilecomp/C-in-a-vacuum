# civ-acpi test_madt_walk_decodes_and_skips

Function ID: CS-d53 (domain CS)

## Tier 1: Beginner

Walks a five-entry stream: an enabled processor, an I/O APIC, an interrupt source override, an unknown entry type, and a disabled processor. All four decoded entries must carry exactly the encoded field values, the unknown entry must vanish without an error, and the fixed fields (local-APIC address, compatibility flag) must be exposed.

## Tier 2: Silicon Reality

O(1) test runtime: one checksum-correct construction over packed fixed-width entries, one parse, one walk with a five-slot backing, and structural equality assertions against the decoded enum values. The unknown entry's six-byte body is arbitrary filler, exercising the skip-whole path.

## Silent Failure Checklist

1. Fallbacks: the unknown-type skip is a documented tolerance, asserted here rather than assumed silent.
2. Truncation: not exercised here.
3. Wrapping: none exercised.
4. Error codes: none expected; any error fails the scenario.
