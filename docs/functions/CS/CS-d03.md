# civ-boot ElfImage::load_segment

Function ID: CS-d03 (domain CS)

## Tier 1: Beginner

Finds the n-th loadable segment in the validated table (null entries are skipped) and returns its geometry: the load address, the file offset, the file size, and the memory size. An index at or past the count of loadable segments returns an empty answer rather than an error, because callers bound their loops by the count this crate exposes.

## Tier 2: Silicon Reality

O(phnum) per query: one linear walk with a type dispatch per entry, four bounds-checked little-endian u64 decodes at the found entry, and a Copy record return; the walk is over the header-proven table so every read is in-bounds. No allocation, no mutation, the seen-count and cursor are the only mutable state.

## Silent Failure Checklist

1. Fallbacks: none; out-of-range indices return None, never a partial or defaulted record.
2. Truncation: unreachable here: the table containment was proven by the header parse and the walk never leaves the contained table.
3. Wrapping: the table-offset computation is an add under the proven containment; no wrap is reachable.
4. Error codes: None for out-of-range indices only; malformed bytes never reach this function (the constructor validated them).
