# EntropyPool::drain_seed

Function ID: CS-a83 (domain CS)

## Tier 1: Beginner

Drains the pool for seeding: requires the claimed-entropy minimum, then returns exactly how many samples and bits were consumed and resets the ledger and ring position to zero.

## Tier 2: Silicon Reality

O(1): one comparison against MIN_SEED_BITS, one struct copy, three counter resets. The drain is exact by construction so the caller's fold and the pool's ledger cannot disagree; the sample values stay in the caller's backing store and the caller folds them with derive_salt.

## Silent Failure Checklist

1. Fallbacks: none; a short account fails closed instead of seeding weak material.
2. Truncation: none; the consumed counts equal the pre-drain ledger exactly.
3. Wrapping: none; counters reset to zero, no arithmetic on drained values.
4. Error codes: NotEnoughEntropy when fewer than MIN_SEED_BITS bits are held; state unchanged.
