# proof_frontend_routing_and_accounting

Function ID: MEM-b37 (domain MEM)

## Tier 1: Beginner

Kani harness proving the front end's routing exactness and aggregate accounting conservation over bounded symbolic interleavings (ticket CEP-106): every request classifies exactly (zero refused, in-range requests routed to the minimal covering enabled class, classable-to-disabled requests refused Exhausted), acceptance matches the harness's own per-class mirror, tickets name their class, and live plus free equals capacity per class and in total after every step.

## Tier 2: Silicon Reality

Kani bounded model over the shipped source; three enabled classes of two slots, at most four symbolic interleaving steps, requests 0..=2048; RUN RESOURCE-LIMITED on the recorded 2026-12-03 attempt (CBMC 6.11.0 out of memory in the 2 vCPU class recording environment during the solving phase; log in verification/evidence/kani/), an honest non-claim, never a pass; the host matrices MEM-c34/c35 pin the same routing and accounting on the bounded geometry. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the classification is asserted against the mirror.
2. Truncation: the model enables three of nine classes; the rest are unit-covered.
3. Wrapping: the counters are asserted to conserve exactly.
4. Error codes: ZeroSizedRequest, RequestTooLarge, Exhausted asserted on the refusal arms.
