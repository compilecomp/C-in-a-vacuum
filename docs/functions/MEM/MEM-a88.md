# DmaPermissions::validate

Function ID: MEM-a88 (domain MEM)

## Tier 1: Beginner

Validates one device permission set: a write-only grant is refused because the entry encoding has no write-only form (honoring it would silently widen read access), and an empty grant is refused because it grants nothing. Read-set grants with either write bit pass. The validation is total and allocation-free.

## Tier 2: Silicon Reality

O(1); two boolean checks. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; both refusals are typed.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: InvalidPermissions for write-only and empty sets.
