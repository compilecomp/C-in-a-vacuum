# EntropyPool::accumulate

Function ID: CS-a82 (domain CS)

## Tier 1: Beginner

Records one sample and its entropy claim. The claim must be at most the u64 sample width, the running sum must stay at or under the pool cap (landing exactly on the cap is accepted; the next positive claim is refused), and the ring must have room; otherwise a typed refusal that changes nothing.

## Tier 2: Silicon Reality

O(1): three bound checks in the documented order (claim width, checked-add cap, ring capacity), one store write, two counter updates. Checked arithmetic means the ledger can neither wrap nor silently saturate; a degraded or adversarial source cannot inflate the seeding budget.

## Silent Failure Checklist

1. Fallbacks: none; every refusal leaves samples, ring position, and accounting byte-identical.
2. Truncation: none; claims above the sample width are refused, not clamped.
3. Wrapping: none; the bits sum uses checked add against ENTROPY_CAP_BITS.
4. Error codes: InvalidEntropyClaim, EntropyCapExceeded, PoolFull, in that evaluation order.
