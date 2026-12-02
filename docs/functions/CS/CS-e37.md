# proof_endpoint_generation_isolation

Function ID: CS-e37 (domain CS)

## Tier 1: Beginner

A machine-checked argument that endpoint tokens cannot be forged or recycled: for every possible sixty-four-bit token value, resolution succeeds exactly when the word's index is in range, its reserved bits are zero, its slot is allocated, and its generation matches the live slot; otherwise the exact forged, stale, or revoked error. Revoking the live endpoint and re-minting its slot closes the previously valid token.

## Tier 2: Silicon Reality

Kani bounded model check: a four-slot registry holding one live, one renewed, one revoked, and one vacant slot; the full symbolic u64 word space against an independent classifier; a deterministic revoke-and-re-mint cycle after the symbolic phase; unwind eight; proof-time only.

## Silent Failure Checklist

1. Fallbacks: none; every word classifies.
2. Truncation: none; decoding is exact.
3. Wrapping: the u16 generation wrap residual (65536 re-creations) is outside the one-cycle bound and documented in endpoint.rs.
4. Error codes: EndpointForged, EndpointRevoked, EndpointStale asserted equal to the oracle's classification.
