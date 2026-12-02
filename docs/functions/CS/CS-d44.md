# civ-acpi Madt::parse

Function ID: CS-d44 (domain CS)

## Tier 1: Beginner

Validates the fixed front matter of the interrupt-description table: the shared header gate, a declared length that must cover the fixed fields, and a nonzero local-APIC address the kernel will program on every CPU. Returns a handle that later walks the entry stream over the same bytes.

## Tier 2: Silicon Reality

O(declared length) for the checksum plus constant work: one length comparison and two bounds-checked u32 reads. Branch shape is three sequential rejections after the shared gate; the returned handle borrows the caller's slice (zero copies, zero allocation) and stores the validated fixed fields so the walk re-reads nothing.

## Silent Failure Checklist

1. Fallbacks: none; a rejected table yields no handle and no field values.
2. Truncation: a declared length below the fixed field area fails closed as BadLength before the fields are read.
3. Wrapping: none; the length is compared, not computed with.
4. Error codes: the shared header arms plus BadLength (fixed area) and ZeroAddress (local-APIC address).
