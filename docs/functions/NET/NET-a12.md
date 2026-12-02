# test_ethernet_parse_rejects_truncated_frame

Function ID: NET-a12 (domain NET)

## Tier 1: Beginner

The Ethernet truncation witness: a thirteen-byte frame and the empty slice fail closed with the exact needed and available lengths, the happy path decodes every field, and an undersized emit buffer refuses to write.

## Tier 2: Silicon Reality

Host-side test witness driving the SliceTooShort arm from both directions (parse and emit) with exact diagnostic fields; the vectors are fixed-size stack arrays.

## Silent Failure Checklist

1. Fallbacks: none; every arm asserts the typed error with exact payloads.
2. Truncation: the thirteen-byte and empty vectors pin the truncation boundary exactly.
3. Wrapping: none; fixed-width fields.
4. Error codes: SliceTooShort with needed fourteen and the actual available length.
