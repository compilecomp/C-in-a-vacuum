# test_large_routing_refusals

Function ID: MEM-c23 (domain MEM)

## Tier 1: Beginner

Adversarial large-object routing matrix (ticket CEP-104): classable requests (zero, one, and the full 8..=2048 class range) are refused with RequestTooSmall so classable requests never consume whole frames, oversized requests above the largest free run fail LargeBackingExhausted, exhaustion of the region table fails LargeRegistryFull, and every refusal is transactional.

## Tier 2: Silicon Reality

Host test target; offline; boundary distribution over the class ceiling and frame counts. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; routing is exact in both directions.
2. Truncation: none; the frame counts are the exact ceiling divisions.
3. Wrapping: checked division arithmetic.
4. Error codes: RequestTooSmall, LargeBackingExhausted, LargeRegistryFull, Overflow.
