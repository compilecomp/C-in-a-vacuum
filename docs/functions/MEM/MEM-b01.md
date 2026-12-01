# proof_entry_codec_roundtrip

Function ID: MEM-b01 (domain MEM)

## Tier 1: Beginner

Kani proof harness: the entry codec is an exact bijection over its legal domain. For every validated flag set and every address inside the encodable window, decode(encode(addr, flags)) is the identity; for every raw u64, decode either refuses with ReservedFlags or returns a pair that re-encodes to exactly the input; no input panics.

## Tier 2: Silicon Reality

Symbolic execution over the full u64 space for addresses, raw entries, and flag combinations, with the validated-flag assumption applied; unwind bound 16 covers the codec's straight-line bodies. Registered in verification/proof-registry.json as MEM-b01; result VERIFIED (recorded central run 2026-12-01, kani 0.68.0/CBMC 6.11.0, 0 failed checks; log verification/evidence/kani/). The property is the mechanical form of the crate's no-invalid-page-table-entry invariant: every entry this crate writes decodes, and every decodable entry re-encodes without drift.

## Silent Failure Checklist

1. Fallbacks: n/a; proof artifact (assertions, not error propagation).
2. Truncation: the round-trip equality is exactly the statement that no field is truncated in either direction.
3. Wrapping: the full symbolic u64 space includes the overflow-pattern addresses.
4. Error codes: the harness pins ReservedFlags as the only decode failure class.
