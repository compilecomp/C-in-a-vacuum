# test_ipv4_parse_rejects_fragments

Function ID: NET-a17 (domain NET)

## Tier 1: Beginner

The fragment-refusal witness: a nonzero fragment offset and the more-fragments flag each reject with the typed Fragmented error carrying the offset and flag; a datagram carrying only the don't-fragment flag parses (the happy path), since it is not a fragment.

## Tier 2: Silicon Reality

Host-side test witness driving both directions of the Fragmented refusal (reassembly is the declared transport ticket) with the DF-only happy path embedded.

## Silent Failure Checklist

1. Fallbacks: none; fragments are refused, never partially interpreted.
2. Truncation: none; the flags word is fixed-width.
3. Wrapping: the fragment offset is decoded in eight-byte units from the masked field, exact.
4. Error codes: Fragmented carrying the raw offset and the more-fragments flag.
