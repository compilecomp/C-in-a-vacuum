# VaIndex::to_va

Function ID: MEM-a68 (domain MEM)

## Tier 1: Beginner

Recombines the five table indices and the page offset back into the 57-bit address they name: the inverse of the decomposition over the low 57 bits. Bits 57 through 63 of the result are clear, and the PML5 index lands in bits 48..=56. Tests and proofs use it to pin that no bits are lost in either direction.

## Tier 2: Silicon Reality

O(1): five shifts and five ORs; no allocation. The round trip is exact over the low 57 bits for any u64 input (decompose, recompose, mask), which is the property the Kani harness proof_canonical_classification_total asserts alongside the index bounds. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; total over every decomposition value.
2. Truncation: none; each field is masked to its 9-bit (or 12-bit) width at construction.
3. Wrapping: shifts are below the u64 width and the fields are bounded by construction.
4. Error codes: none; the result is always a well-formed low-57-bit address.
