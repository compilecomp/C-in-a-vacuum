# PageLevels::from_la57

Function ID: MEM-a57 (domain MEM)

## Tier 1: Beginner

Turns one boolean, the CR4.LA57 detection result read by the caller, into the paging mode value: true selects the 5-level mode with 57-bit canonicality and a PML5 walk, false selects the historical 4-level mode. The register read itself stays outside this crate (kernel core, port scope); this function only interprets the bit. Both inputs are accepted, so it never fails.

## Tier 2: Silicon Reality

O(1) selection, compile-time foldable per call site; no allocation, no memory access beyond the argument. The mode this returns decides walk depth (4 or 5 levels) and which canonicality rule refuses addresses, so a wrong detection result selects the wrong rule, but both rules fail closed: each mode refuses its own non-canonical class with a typed error before any walk. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; total over both detection results.
2. Truncation: none; the boolean maps to exactly one of two variants.
3. Wrapping: none; no arithmetic.
4. Error codes: none; the mode error surfaces later as NonCanonical or NonCanonical57 at walk time.
