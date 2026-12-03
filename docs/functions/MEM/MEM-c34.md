# test_frontend_routing_matrix

Function ID: MEM-c34 (domain MEM)

## Tier 1: Beginner

Adversarial front-end routing matrix (ticket CEP-106): the zero request and requests above the largest class (2049, a large interior size, usize::MAX) are typed refusals naming their routes, every in-range request maps to exactly its minimal covering class (the 1..=8, 9..=16, and 17..=32 boundaries and interiors), classable-to-disabled requests fail closed Exhausted, class-full at exactly the two-slot capacity with service restored per free, fill-drain-refill across all classes with aggregate conservation at every step, and every ticket names its routed class.

## Tier 2: Silicon Reality

Host test target; offline; boundary-dominant distribution at every class edge. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the classification is asserted exactly.
2. Truncation: the class range is the shipped 8..=2048.
3. Wrapping: the counters conserve exactly.
4. Error codes: ZeroSizedRequest, RequestTooLarge, Exhausted.
