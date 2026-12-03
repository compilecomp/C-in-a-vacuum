# test_frontend_misroute_authority

Function ID: MEM-c36 (domain MEM)

## Tier 1: Beginner

Adversarial misroute authority matrix (ticket CEP-106): on a fresh front end with deterministic slot indices and generations, a misroute onto the named class's free slot hits the occupancy check, a misroute onto a live slot with the wrong generation is stale, and the fully valid (index, generation) pair under another class's name passes the named slab's validation (the documented TM-3 authority residual) freeing the named class's slot while the issuing class's slot stays live.

## Tier 2: Silicon Reality

Host test target; offline. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the residual is asserted as observable behavior, never silent.
2. Truncation: the class statistics are exact.
3. Wrapping: the generations are the fresh zeros.
4. Error codes: SlotNotLive, StaleHandle on the refusal arms; the acceptance arm is the documented residual.
