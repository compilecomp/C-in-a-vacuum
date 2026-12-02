# proof_ipv4_parse_fail_closed

Function ID: NET-b03 (domain NET)

## Tier 1: Beginner

A machine-checked argument that the IPv4 gate is an exact iff: over every possible twenty-byte header (the checksum field pre-computed consistent by construction, so the length and classification properties are isolated), parse accepts exactly when the version, header-length, total-length containment, no-fragment, and protocol conditions all hold, produces exactly the documented error arm in the fixed precedence otherwise, and decodes every accepted field byte-exactly.

## Tier 2: Silicon Reality

Kani bounded model check: the full symbolic twenty-byte space with the checksum fixed consistent through the crate's own compute (the ChecksumMismatch arm is unit-pinned instead, declared bound); the acceptance condition is recomputed independently inside the harness; unwind 64; proof-time only.

## Silent Failure Checklist

1. Fallbacks: none; acceptance and every rejection arm are asserted exact against the independent condition.
2. Truncation: the containment condition covers both directions (below the header length, beyond the slice bound of the fixed frame).
3. Wrapping: the header length derives from the masked nibble; the u16 total length bounds the arithmetic.
4. Error codes: BadVersion, BadIhl, BadTotalLength, Fragmented, UnsupportedProtocol asserted in the documented precedence.
