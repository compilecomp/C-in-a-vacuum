# civ-acpi parse_fadt

Function ID: CS-d46 (domain CS)

## Tier 1: Beginner

Validates the minimum field set the kernel needs from the fixed-feature table: the system-control interrupt number, the two power-management event-block base addresses, and the flags word whose reset-register bit the reboot path trusts. Every field is read only after the declared length proves it exists; the primary event block must be nonzero (the secondary may be absent); and when the flags claim a reset register, the declared length must actually carry it.

## Tier 2: Silicon Reality

O(declared length) for the checksum plus constant work: one length comparison, one nonzero test, one flag-versus-length consistency check, and four bounds-checked field reads (u16 and three u32). Branch shape is three sequential rejections after the shared gate; constant memory, no allocation. The minimal contract is the field set through the flags word, so the older short form fails closed as insufficient (documented; broader per-version coverage is ticket CEP-128).

## Silent Failure Checklist

1. Fallbacks: none; a zeroed secondary event block is a documented wire-contract value, not a fabricated default.
2. Truncation: a declared length below the minimal field set fails closed before any field is read; a reset claim without the register bytes fails the consistency check.
3. Wrapping: none; flags are masked, not computed with.
4. Error codes: the shared header arms plus BadLength (minimal set, reset consistency) and ZeroAddress (primary event block).
