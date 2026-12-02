# test_arp_parse_rejects_unknown_operation

Function ID: NET-a15 (domain NET)

## Tier 1: Beginner

The ARP operation witness: an operation outside request and reply rejects with the typed UnsupportedOp error carrying the raw value, and the reply-direction round trip (parse then emit) reproduces the frame exactly.

## Tier 2: Silicon Reality

Host-side test witness driving the UnsupportedOp arm and the reply-direction emit identity; the request-direction identity lives in the layout test.

## Silent Failure Checklist

1. Fallbacks: none; unknown operations are typed rejections.
2. Truncation: none; fixed-width fields.
3. Wrapping: none; fixed-width fields.
4. Error codes: UnsupportedOp carrying the raw operation value.
