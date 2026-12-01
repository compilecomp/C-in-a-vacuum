# addr::is_canonical

Function ID: MEM-a29 (domain MEM)

## Tier 1: Beginner

Reports whether a virtual address is canonical under 48-bit addressing: bits 48 through 63 must all equal bit 47. The function is total over every u64; a non-canonical address is classified as false, never an error or a panic.

## Tier 2: Silicon Reality

O(1): one right shift by the sign bit (47) and two comparisons against zero and the 17-one tail mask; lower-bound optimal because deciding the question requires reading exactly those 17 bits once. Mapping, unmapping, and protection operations apply this predicate before any walk, so a non-canonical address costs one constant-time classification and can never reach table indexing. The 57-bit canonicality of LA57 5-level paging is out of scope (ticket CEP-99).

## Silent Failure Checklist

1. Fallbacks: none; classification only, no state.
2. Truncation: n/a; the predicate reads bits, it does not modify addresses.
3. Wrapping: one shift with a compile-time-constant count below 64; total over u64.
4. Error codes: none; callers classify the false answer as NonCanonical.
