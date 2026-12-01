# derive::mix64

Function ID: CS-a87 (domain CS)

## Tier 1: Beginner

Computes the invertible avalanche finalizer over one u64: xor-shift, odd multiply, xor-shift, odd multiply, xor-shift, with all constants named.

## Tier 2: Silicon Reality

O(1): two wrapping multiplies, three shifts, three xors. Invertibility makes the injectivity argument mechanical; this is a diffuser, not a cryptographic primitive (ticket CEP-107), and it adds zero secrecy by design.

## Silent Failure Checklist

1. Fallbacks: none; total over the full u64 range.
2. Truncation: none.
3. Wrapping: wrapping multiply is the documented arithmetic, never an overflow panic.
4. Error codes: none; total.
