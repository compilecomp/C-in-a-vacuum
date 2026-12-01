# SlotHandle::from_raw

Function ID: MEM-a54 (domain MEM)

## Tier 1: Beginner

Rebuilds a slot handle from a raw, untrusted u64 value; every u64 is a legal encoding and validation happens at resolution.

## Tier 2: Silicon Reality

O(1): single register move. Handles cross subsystem boundaries as raw values, so this is the intake point where the TM-3 adversary model begins: no assumption is made about provenance, and free and slot_mut validate index range, occupancy, and generation before any effect. The Kani fail-closed harness runs the full u64 space through this constructor.

## Silent Failure Checklist

1. Fallbacks: none; every raw value reaches validation and classifies.
2. Truncation: the low 32 bits become the slot index and are bounds-checked against the metadata length at resolution; the high 32 bits become the generation and are compared, not truncated.
3. Wrapping: none in the constructor itself.
4. Error codes: the resolution errors (InvalidSlot, SlotNotLive, StaleHandle) classify every non-live raw value; pinned by Kani harness MEM-b09.
