# civ-acpi proof_tabledir_parse_bounded

Function ID: CS-e08 (domain CS)

## Tier 1: Beginner

Machine-checked claim over a 52-byte table-of-contents image with a symbolic declared length from zero to sixty and fully symbolic entry addresses: parsing never crashes or reads out of bounds, the entry count is exactly (length minus header) over the entry size, every malformed length class is rejected, zero entries are rejected, and acceptance holds exactly when the length is well-formed and every entry is nonzero.

## Tier 2: Silicon Reality

Bounded model: one symbolic 52-byte array with fixed signature and revision, a symbolic declared u32 bounded at sixty, a windowed checksum fixup loop so the length arms are isolated, and a mirrored two-iteration entry loop; unwind bound ninety-six. Directional assertions cover each malformed class and each zero-entry position, plus an exact-count equality on acceptance.

## Silent Failure Checklist

1. Fallbacks: none claimed; the count is exact by assertion.
2. Truncation: below-header, beyond-slice, and non-multiple lengths are all inside the symbolic range.
3. Wrapping: the checksum fixup loop uses wrapping u8 arithmetic over the declared window.
4. Error codes: BadLength (malformed classes) and ZeroAddress (entry positions) are pinned by directional assertions; acceptance is pinned by the exact iff.
