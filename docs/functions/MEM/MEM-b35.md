# proof_large_handle_fail_closed

Function ID: MEM-b35 (domain MEM)

## Tier 1: Beginner

Kani harness proving the large handle authority over the full u64 space (ticket CEP-104): every raw u64 value presented to free and region_mut is either a live region's exact current handle or a typed refusal (never a wrong region's bytes), and the request classification refusals (classable, oversized, unbacked) are exact.

## Tier 2: Silicon Reality

Kani bounded model over the shipped source; full-u64 symbolic handle space, four-frame arena with a three-entry registry; VERIFIED on the recorded 2026-12-03 run after the Overflow-arm and unwind repairs the first run disclosed (log in verification/evidence/kani/). Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the handle space is exhausted symbolically.
2. Truncation: none; the raw value is the full u64.
3. Wrapping: the encoding decode is asserted exact.
4. Error codes: InvalidSlot, SlotNotLive, StaleHandle asserted on the refusal arms.
