# CacheFrontEnd::free

Function ID: MEM-a113 (domain MEM)

## Tier 1: Beginner

Routes a ticket by its class and frees the slot named by its handle after the named slab's full validation (ticket CEP-106): the front end's own class check (InvalidClass at or beyond the count, SlotNotLive for a disabled class) plus the slab's three-stage handle validation discharge double frees, stale generations, and forged values; state is unchanged on every error path.

## Tier 2: Silicon Reality

O(1) class check plus the class slab's O(1) free; host test target. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; a misrouted or forged ticket is a typed refusal.
2. Truncation: the ticket's class and handle components are the exact issuing pair.
3. Wrapping: the generation model is the slab's.
4. Error codes: InvalidClass, SlotNotLive, InvalidSlot, StaleHandle.
