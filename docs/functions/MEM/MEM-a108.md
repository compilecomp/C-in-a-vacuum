# TypedSlab::new

Function ID: MEM-a108 (domain MEM)

## Tier 1: Beginner

Constructs the typed wrapper over the slab's backing, metadata, and the tag store (ticket CEP-105): validates the slot-size constant against the slab configuration and the tag store's length against the capacity before any stamp is written, so no partially initialized wrapper can exist.

## Tier 2: Silicon Reality

O(capacity) validation and clears; host test target. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; a mismatched tag store or slot size is a typed refusal before any write.
2. Truncation: the tag store is exactly one u64 per slot.
3. Wrapping: none; plain length arithmetic.
4. Error codes: InvalidArgument and the slab construction taxonomy.
