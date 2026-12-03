# AddressSpace::inspect_uniform_range

Function ID: MEM-a78 (domain MEM)

## Tier 1: Beginner

Reads one 512-entry child table and decides whether the whole range can become one leaf. Every slot must be occupied, every entry must decode, all 512 flag sets must be exactly equal, every physical address must equal the first plus the slot times the frame stride, and the run's base must be aligned to the leaf class. Any deviation is a typed refusal; nothing is ever written. A page-size bit at the page-table level is structurally impossible and classified as such.

## Tier 2: Silicon Reality

O(512) decodes and comparisons per call, allocation-free, no mutation. The expected-address arithmetic uses checked_mul and checked_add, so a non-contiguous or overflowing run is a typed refusal rather than a silent wrap. The child page-size expectation is derived from the mode's walk geometry, so the 4 KiB and 2 MiB child classes are checked by their own structural rules. Cycles are not measured (pending the CIV-4 hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; every deviation is a typed error.
2. Truncation: the base alignment gate runs before any leaf is minted.
3. Wrapping: checked arithmetic in the expected-address computation.
4. Error codes: NotCoalescible for content violations; InvalidEntry for a misplaced page-size bit; ReservedFlags forwarded from decode.
