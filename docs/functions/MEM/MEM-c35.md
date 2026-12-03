# test_frontend_free_and_validation

Function ID: MEM-c35 (domain MEM)

## Tier 1: Beginner

Adversarial ticket validation matrix (ticket CEP-106): free and slot_mut refuse classes at and beyond the count and tickets naming a disabled class; a freed ticket's second presentation is a double free; a generation mismatch is stale; a forged u64::MAX handle is invalid; the cross-class misroute onto a free or wrong-generation slot is refused by the named slab's validation; and every refusal leaves the nine-class state witness bit-identical.

## Tier 2: Silicon Reality

Host test target; offline; adversary-dominant distribution. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; every forged or stale ticket is classified.
2. Truncation: the witness covers every class.
3. Wrapping: the generation arithmetic is exact.
4. Error codes: InvalidClass, SlotNotLive, StaleHandle, InvalidSlot.
