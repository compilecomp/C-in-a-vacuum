# is_canonical_57

Function ID: MEM-a56 (domain MEM)

## Tier 1: Beginner

Checks whether a 64-bit address is canonical under LA57 5-level paging: bits 57 through 63 must all equal bit 56. Every 48-bit canonical address also passes this check, and the addresses that pass only this one are exactly the extra range the fifth level adds. The check never fails or panics; a bad address is simply reported as false.

## Tier 2: Silicon Reality

O(1): one right shift and two comparisons, constant folded on hot paths. Deciding whether eight bits are all zeros or all ones requires reading them, so the form is lower-bound optimal; benchmark receipts are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91). No memory beyond the argument register. The 5-level walk reads the PML5 index from bits 48..=56, so a 57-bit-noncanonical address can never reach that index: the predicate is called before any walk in 5-level spaces.

## Silent Failure Checklist

1. Fallbacks: none; the predicate is total over every u64 and answers true or false.
2. Truncation: none; the tail comparison reads bits 56..=63 directly.
3. Wrapping: the shift count (56) is below the u64 width, so the shift is well-defined.
4. Error codes: none; callers classify refusals (NonCanonical57 in 5-level spaces) after observing false.
