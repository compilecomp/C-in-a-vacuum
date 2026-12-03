# TypedSlab::free_typed

Function ID: MEM-a110 (domain MEM)

## Tier 1: Beginner

Frees through the registered destructor only when the slot's stamped type matches the presenting type (ticket CEP-105): a wrong-type free is refused with TypeMismatch and leaves the slab and the tag store bit-identical; the handle taxonomy (stale, forged, not live) is checked before the tag comparison; the stamp resets to null on every release so no later epoch inherits it.

## Tier 2: Silicon Reality

The slab's O(1) free plus the destructor hook and one tag clear; host test target. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; a mismatched type is a typed refusal, never a silent best-effort finalize.
2. Truncation: the destructor sees the full slot bytes.
3. Wrapping: the tag comparison is exact equality.
4. Error codes: InvalidSlot, SlotNotLive, StaleHandle before the tag check; TypeMismatch at the tag check.
