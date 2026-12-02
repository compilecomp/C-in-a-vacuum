# proof_ethernet_round_trip_fail_closed

Function ID: NET-b02 (domain NET)

## Tier 1: Beginner

A machine-checked argument that the Ethernet codec is total and exact: over every possible fourteen-byte header, parse never panics and always succeeds, the EtherType classification equals the independent three-way condition, construct-then-parse is the field-exact identity, the dispatch gate errors exactly for the unknown types, and a thirteen-byte slice fails closed with the truncation error.

## Tier 2: Silicon Reality

Kani bounded model check: the full symbolic fourteen-byte header space (every destination, source, and EtherType value reachable) plus the fixed thirteen-byte truncation probe; unwind 32; proof-time only, excluded from kernel builds by cfg(kani).

## Silent Failure Checklist

1. Fallbacks: none; unknown types are asserted as the typed classification and gate error, never silent.
2. Truncation: the thirteen-byte probe pins the truncation boundary exactly.
3. Wrapping: none; fixed-width fields.
4. Error codes: SliceTooShort for the truncation probe; UnsupportedEtherType carrying the raw value on the gate arm.
