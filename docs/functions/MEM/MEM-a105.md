# LargeHandle::from_raw

Function ID: MEM-a105 (domain MEM)

## Tier 1: Beginner

Rebuilds a large handle from a raw, untrusted u64 (ticket CEP-104): the value crosses subsystem boundaries as an opaque word and no assumption is made about its provenance; free and region_mut validate every component before any use.

## Tier 2: Silicon Reality

O(1); const fn; the adversarial entry point of the TM-3 handle model. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; any raw value is either valid or refused downstream.
2. Truncation: the decoding is the exact pack inverse.
3. Wrapping: arbitrary raw values decode to some (index, generation) pair; out-of-range pairs are refused at validation.
4. Error codes: none of its own; the consumers' InvalidSlot, SlotNotLive, StaleHandle.
