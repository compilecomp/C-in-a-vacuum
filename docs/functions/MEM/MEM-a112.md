# CacheFrontEnd::alloc

Function ID: MEM-a112 (domain MEM)

## Tier 1: Beginner

Routes a request by size class and allocates one slot of that class's slab (ticket CEP-106): zero requests are refused, requests above the largest class name the large-object route (RequestTooLarge, ticket CEP-104), every other request maps to the minimal covering class whose slab allocates the slot; a disabled or full class fails closed with Exhausted (no growth path by design).

## Tier 2: Silicon Reality

O(log request) classification plus the class slab's O(1) allocation; host test target. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the classification is the proven minimal-covering rule.
2. Truncation: the class table is the shipped 8..=2048 power-of-two range.
3. Wrapping: none; the classification is a comparison ladder.
4. Error codes: ZeroSizedRequest, RequestTooLarge, Exhausted.
