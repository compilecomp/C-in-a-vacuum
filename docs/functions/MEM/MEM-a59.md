# PageLevels::is_canonical

Function ID: MEM-a59 (domain MEM)

## Tier 1: Beginner

Applies the mode's own canonicality rule to one address: 4-level mode checks that bits 48 through 63 equal bit 47, and 5-level mode checks that bits 57 through 63 equal bit 56. One dispatch, so the two modes can never disagree about which rule they apply. The answer is a plain boolean; the caller turns a false into the mode's typed error.

## Tier 2: Silicon Reality

O(1): one match arm, one shift, two comparisons. No allocation. Every mapping, unmapping, protection, split, and coalesce in the crate classifies its address through this dispatch before touching the hierarchy, so the refusal width is a property of the space, not of each call site. Every 48-bit canonical address also passes the 5-level rule; the difference class is exactly the PML5 index range. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; total over both modes and every u64.
2. Truncation: none; the tail comparison reads the sign-extension bits directly.
3. Wrapping: shift counts (47 and 56) are below the u64 width.
4. Error codes: none here; the paired canonical_error accessor names NonCanonical (Four) or NonCanonical57 (Five).
