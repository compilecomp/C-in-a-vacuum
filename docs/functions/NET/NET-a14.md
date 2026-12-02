# test_arp_parse_rejects_wrong_layout

Function ID: NET-a14 (domain NET)

## Tier 1: Beginner

The ARP layout witness: every layout arm (short frame, long frame, wrong hardware type, wrong protocol type, wrong hardware length, wrong protocol length) rejects with the named sub-arm and offending value, the happy path decodes all four addresses byte-exactly, and emitting a parsed frame reproduces the original bytes.

## Tier 2: Silicon Reality

Host-side test witness driving every BadArpLayout sub-arm plus both frame-length arms; the byte-exact decode and emit identity pin the same properties harness NET-b04 proves over the full symbolic frame space.

## Silent Failure Checklist

1. Fallbacks: none; every wrong dialect is a typed rejection, never an interpretation.
2. Truncation: the short and long arms pin the exact frame-length boundary (no pad tolerance on this codec's slice).
3. Wrapping: none; fixed-width fields.
4. Error codes: SliceTooShort and BadArpLayout with each violated-check sub-arm.
