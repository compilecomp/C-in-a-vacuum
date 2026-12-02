# proof_icmp_echo_transform_exact

Function ID: NET-b05 (domain NET)

## Tier 1: Beginner

A machine-checked argument that the echo reply is an exact mirror: over every symbolic identifier, sequence, payload, and address pair on fixed well-formed request shapes, the request round-trips on both layers, the built reply re-parses on both layers with the addresses swapped exactly, the type and code set to the reply values, the identifier, sequence, and payload preserved byte-for-byte, and both recomputed checksums fold to all-ones (they verify).

## Tier 2: Silicon Reality

Kani bounded model check: an eight-byte symbolic payload with symbolic identifier, sequence, and IPv4 addresses over fixed well-formed request shapes (option-free composed header with fixed identification and TTL); unwind 64 covers the checksum folds over the thirty-six-byte frame; proof-time only.

## Silent Failure Checklist

1. Fallbacks: none; preservation and swap are asserted exact, never defaulted.
2. Truncation: the payload window is the fixed eight-byte bound; longer echo payloads are unit-covered.
3. Wrapping: the checksum identities are asserted in the one's-complement domain where the two-zeros corner is handled by construction.
4. Error codes: no typed errors; both parses must succeed on the well-formed shapes and every transform assertion is exact.
