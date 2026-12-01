# EntropyPool::accounting

Function ID: CS-a84 (domain CS)

## Tier 1: Beginner

Returns the read-only accounting triple (samples, bits, capacity) so the seeding policy can decide without draining.

## Tier 2: Silicon Reality

O(1) copy of three already-maintained fields. The witness is a plain value type; the policy functions can_seed and refill_needed consume it as pure inputs, keeping the decision checkable.

## Silent Failure Checklist

1. Fallbacks: none; the triple is always present.
2. Truncation: none; u32 bits and usize samples are exact for the bounded pool.
3. Wrapping: none; read-only.
4. Error codes: none; total.
