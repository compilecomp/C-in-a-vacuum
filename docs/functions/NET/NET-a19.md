# test_icmp_echo_reply_transform_exact

Function ID: NET-a19 (domain NET)

## Tier 1: Beginner

The echo exchange witness: a composed request round-trips on both layers (IPv4 parse plus ICMP parse), the built reply re-parses on both layers, the addresses are swapped exactly, the type and code are the reply values, the identifier, sequence, and payload are preserved byte-for-byte, and both recomputed checksums fold to all-ones; non-echo types and short messages reject with their typed arms.

## Tier 2: Silicon Reality

Host-side test witness pinning the end-to-end request-to-reply exchange exactly (the same properties harness NET-b05 proves over bounded symbolic echo messages) plus the UnsupportedType and truncation arms of the ICMP gate.

## Silent Failure Checklist

1. Fallbacks: none; the transform asserts exact preservation and swap, never defaults.
2. Truncation: the truncation arm pins the eight-byte echo-header boundary.
3. Wrapping: none; fixed-width fields.
4. Error codes: UnsupportedType for non-echo types; SliceTooShort below the echo header.
