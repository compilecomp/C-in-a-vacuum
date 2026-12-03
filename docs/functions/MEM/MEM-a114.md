# CacheFrontEnd::slot_mut

Function ID: MEM-a114 (domain MEM)

## Tier 1: Beginner

Routes a ticket by its class and resolves the handle to the slot's exclusive byte range (ticket CEP-106): the class check and the named slab's full handle validation run on every access, and the borrow tie prevents aliasing between the slot view and the front end's control state.

## Tier 2: Silicon Reality

O(1) class check plus the class slab's O(1) validation; host test target. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the slice is exactly the slot.
2. Truncation: the slot bounds are the class's exact object size.
3. Wrapping: none; the bounds are the construction's.
4. Error codes: InvalidClass, SlotNotLive, InvalidSlot, StaleHandle (the use-after-free discharge).
