# civ-acpi Madt::entries

Function ID: CS-d45 (domain CS)

## Tier 1: Beginner

Walks the packed interrupt-structure stream one entry at a time: each entry must declare a length of at least its two-byte header and fit inside the table; the three entry types the kernel consumes (processor local APIC, I/O APIC, interrupt source override) must carry their exact fixed lengths, and the I/O-APIC register address must be word-aligned. Unknown entry types are skipped whole. Decoded entries land in caller-provided storage and the count is returned; the walk ends exactly at the table end or fails with a named error.

## Tier 2: Silicon Reality

O(entry area): one linear pass, constant work per step, at most half the entry area in steps because every step consumes at least the two-byte header; the loop counter strictly increases so termination is structural. Memory pattern is two byte loads per step plus bounds-checked field reads for decoded types and one write into the caller backing; no allocation. On error the backing keeps the prefix decoded so far as diagnostic evidence (documented, not a success state).

## Silent Failure Checklist

1. Fallbacks: unknown entry types are skipped (documented tolerance, not a silent fallback); every malformed entry is a typed rejection.
2. Truncation: trailing bytes too few for an entry header fail closed as EntryOverrun; a known type with a short body fails as BadLength before any field read.
3. Wrapping: the remaining-bytes arithmetic is a subtraction under the loop bound; no wrap is reachable.
4. Error codes: BadLength, EntryOverrun, BadAlignment, BackingTooSmall, per the documented check order (header, fit, exact length, alignment, capacity).
