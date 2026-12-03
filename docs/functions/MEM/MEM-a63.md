# encode_1g_leaf

Function ID: MEM-a63 (domain MEM)

## Tier 1: Beginner

Encodes one 1 GiB leaf page-table entry: the physical address must be 1 GiB-aligned and inside the 52-bit encodable window, and the flag set must pass validation with the large-page flag clear, because the operation sets the PS bit itself (the granularity is structural). The result is the exact u64 a hardware walker consumes for a 1 GiB leaf at a PDPT slot. Misaligned or overflowing addresses are refused, never truncated.

## Tier 2: Silicon Reality

O(1): one alignment test against the 1 GiB offset mask, one structural-flag test, then the shared codec (one window mask, one validation, one OR). No allocation. The PS bit lands at bit 7 of a level-three entry, the only legal position for the 1 GiB class; the shared encode is the single minting gate, so every 1 GiB leaf this crate writes decodes by construction. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; every refusal mints nothing.
2. Truncation: a physical address with bits below or above the encodable window is refused with InvalidAddress instead of being masked.
3. Wrapping: no arithmetic beyond bit assembly.
4. Error codes: InvalidAddress for a misaligned or out-of-window base; InvalidFlags for a refused combination or a caller-supplied large_page flag.
