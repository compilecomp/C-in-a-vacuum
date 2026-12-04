# proof_drbg_ceiling_and_resume_domain

Function ID: CS-b56 (domain CS)

## Tier 1: Beginner

Kani harness for the DRBG bounds (ticket CEP-107): the resume domain classifies the full symbolic u64 counter space exactly (zero and above-ceiling refuse, producible counters accept with the state carried), and the ceiling refuses generate with ReseedRequired, byte-identical working state, and no output write; the instantiate-determinism arm was removed after the recorded first attempt exceeded the CBMC memory budget (host-pinned by the CS-c119 differential matrix).

## Tier 2: Silicon Reality

Kani bounded model over the shipped source; VERIFIED on the recorded 2026-12-04 cargo kani run (kani 0.68.0/CBMC 6.11.0, log in verification/evidence/kani/); the arms are crypto-free state-machine arms (the ceiling refuses at the counter gate before any HMAC). Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the classification is asserted exact over the full counter space.
2. Truncation: none; the state is 96 bytes plus the counter.
3. Wrapping: the counter domain check is exact.
4. Error codes: InvalidArgument and ReseedRequired asserted on the refusal arms.
