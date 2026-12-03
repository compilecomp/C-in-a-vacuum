# proof_split_tlb_full_is_transactional

Function ID: MEM-b21 (domain MEM)

## Tier 1: Beginner

Kani proof harness: the split's ring-full abort is transactional. With a 2 MiB leaf mapped and the invalidation ring filled with its 16 events, the split refuses with TlbFull, every one of the 2048 backing words equals the pre-split snapshot, the accounting and the ring fill are unchanged, and the leaf still answers queries; after a drain the same split succeeds, gains exactly one table, and queues exactly one event.

## Tier 2: Silicon Reality

Symbolic execution over a four-table arena with a concrete canonical aligned va and pa (the refusal property is state-based) and symbolic validated flags; the ring is filled through the same ring the operations enqueue into; unwind bound 2100 covers the snapshot loops and the successful split. Registered in verification/proof-registry.json as MEM-b21; result UNVERIFIED (registered; pending the central run). The whole-word comparison is the strongest observable form of the transactionality profile: the event-before-mutation ordering is exactly what the full ring exercises.

## Silent Failure Checklist

1. Fallbacks: n/a; proof artifact (assertions, not error propagation).
2. Truncation: the whole-backing equality is the statement that nothing was partially written.
3. Wrapping: the direct ring fill is bounded by the ring capacity.
4. Error codes: the harness pins TlbFull as the abort class and the post-drain success.
