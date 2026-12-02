# civ-acpi proof_ioapic_entries_decoded

Function ID: CS-e10 (domain CS)

## Tier 1: Beginner

Machine-checked claim over a single I/O-APIC entry with a fully symbolic identifier, register address, and interrupt base: the walk never crashes, accepts exactly when the address is word-aligned (rejecting with the alignment error otherwise), and on acceptance the decoded entry preserves the address and the interrupt base exactly as encoded.

## Tier 2: Silicon Reality

Bounded model: one symbolic 56-byte image with fixed header, fixed fields, fixed entry type and exact length, and a construction-time checksum fixup; one alignment test mirrored from the raw address and one structural equality against the decoded enum; unwind bound sixty-four.

## Silent Failure Checklist

1. Fallbacks: none claimed; the iff is exact.
2. Truncation: not exercised here (the walk harness owns that arm).
3. Wrapping: the alignment test is a modulo against a named constant.
4. Error codes: BadAlignment is pinned by the exact iff; acceptance carries the field-preservation equality.
