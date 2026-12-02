# test_ipv4_parse_rejects_version_ihl_length

Function ID: NET-a16 (domain NET)

## Tier 1: Beginner

The IPv4 header witness: a wrong version, a header-length nibble below five, and both containment directions of the total-length field (below the header, beyond the handed-over bytes) each reject with the named arm; the happy path decodes every field and returns exactly the declared payload window.

## Tier 2: Silicon Reality

Host-side test witness driving the BadVersion, BadIhl, and both BadTotalLength directions with the happy path embedded; the containment arm is the truncation-trust refusal the Kani harness NET-b03 proves over the full symbolic space.

## Silent Failure Checklist

1. Fallbacks: none; every claim the bytes do not back is a typed rejection.
2. Truncation: the beyond-the-slice arm pins the containment boundary exactly; the happy path returns the declared window only.
3. Wrapping: none; the u16 length field bounds the arithmetic.
4. Error codes: BadVersion, BadIhl, BadTotalLength (both directions).
