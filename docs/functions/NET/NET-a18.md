# test_ipv4_parse_rejects_corruption

Function ID: NET-a18 (domain NET)

## Tier 1: Beginner

The IPv4 checksum witness: a corrupted header (the folded sum no longer all-ones) rejects with the typed ChecksumMismatch carrying the stored and carried values; an unmodeled protocol rejects with the typed UnsupportedProtocol arm; and the exact outbound round trip (compose, emit, re-parse) verifies, including the length-consistency refusal of the whole-datagram emit.

## Tier 2: Silicon Reality

Host-side test witness driving the ChecksumMismatch and UnsupportedProtocol arms and pinning the outbound compose-emit-parse consistency (the emit direction recomputes through the same kernel the parse gate verifies with); the same identity is exercised symbolically by the echo harness's reply construction.

## Silent Failure Checklist

1. Fallbacks: none; corruption is a typed rejection with both values exposed for diagnostics.
2. Truncation: the emit consistency arm refuses a length claim the bytes do not back.
3. Wrapping: none; the checksum domain handles the two-zeros corner by construction.
4. Error codes: ChecksumMismatch (stored and carried values), UnsupportedProtocol, BadTotalLength on the length-consistency arm, SliceTooShort on the emit arm.
