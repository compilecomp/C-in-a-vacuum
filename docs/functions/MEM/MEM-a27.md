# entry::decode

Function ID: MEM-a27 (domain MEM)

## Tier 1: Beginner

Unpacks one page-table entry into its physical address and flag set, refusing any entry that carries flag bits outside the seven bits the model knows. The returned address is always 4 KiB-aligned because the address field is masked, not trusted.

## Tier 2: Silicon Reality

O(1): one AND for the flag field, one AND for the address field, and one from_raw that rejects unknown bits; total and panic-free over the full u64 input space. Every walk level (map, unmap, protect, query) reads entries through this single decoder, so the worst case is one constant-time decode per level, four per deepest 4 KiB walk. Decode is deliberately wider than encode: it accepts not-present-but-writable transition encodings a debugger or firmware could hand the kernel, while encode refuses to mint them; the asymmetry is the documented boundary between reading state and creating it. Unknown-bit rejection covers PWT, PCD, PAT-position bits 8..=11, and bits 52..=62, which real hardware would partly ignore; the model refuses them fail-closed instead.

## Silent Failure Checklist

1. Fallbacks: none; an undecodable entry stops the walk with a typed error rather than being interpreted.
2. Truncation: the address is the exact 12..=51 field; no bits outside it are invented or dropped.
3. Wrapping: masks only; total over u64.
4. Error codes: ReservedFlags is the only failure class (bits outside FLAG_MASK).
