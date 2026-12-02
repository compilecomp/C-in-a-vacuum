# proof_arp_layout_exact

Function ID: NET-b04 (domain NET)

## Tier 1: Beginner

A machine-checked argument that only the one fixed ARP layout yields fields: over every possible twenty-eight-byte frame, parse accepts exactly when the hardware type, protocol type, both address lengths, and the operation all match the Ethernet/IPv4 constants; every violation produces exactly the named layout sub-arm or the operation error; accepted frames decode all four addresses byte-exactly; and emitting a parsed frame reproduces the original bytes exactly.

## Tier 2: Silicon Reality

Kani bounded model check: the full symbolic twenty-eight-byte frame space (the exact-length boundary included by the fixed array size); the layout condition is recomputed independently inside the harness; unwind 32; proof-time only.

## Silent Failure Checklist

1. Fallbacks: none; every wrong dialect is the exact named arm, never an interpretation.
2. Truncation: the exact frame-length boundary is fixed by the array size, so no truncation path exists in the model.
3. Wrapping: none; fixed-width fields.
4. Error codes: BadArpLayout with each violated-check sub-arm; UnsupportedOp echoing the decoded operation.
