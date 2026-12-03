# proof_frontend_construction_fail_closed

Function ID: MEM-b38 (domain MEM)

## Tier 1: Beginner

Kani harness proving the front end's construction gate over symbolic per-class capacities and slice lengths (ticket CEP-106): every combination is either carved exactly as declared or refused with the typed error, and a sentinel-filled arena proves no write happens on any refusal path.

## Tier 2: Silicon Reality

Kani bounded model over the shipped source; symbolic capacities 0..=2 for three classes with symbolic arena and metadata use lengths and the no-write sentinel; RUN RESOURCE-LIMITED on the recorded 2026-12-03 attempt (CBMC 6.11.0 out of memory during the solving phase; log in verification/evidence/kani/), an honest non-claim, never a pass; the construction matrix MEM-c33 pins the same gate on the host. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the no-write sentinel is asserted byte-exact.
2. Truncation: the capacity space is bounded; larger tables are unit-covered.
3. Wrapping: checked geometry sums asserted on the acceptance arm.
4. Error codes: InvalidArgument, BackingMismatch, Overflow asserted on the refusal arms.
