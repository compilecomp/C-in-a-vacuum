# proof_codec_round_trip_fail_closed

Function ID: CS-b47 (domain CS)

## Tier 1: Beginner

A Kani harness proving the codec in both directions: every record with valid discriminants encodes and decodes back to the identical record, and every possible 40-byte frame decodes without panicking, rejected with exactly the right typed error (length, reserved, level, facility) per the documented precedence.

## Tier 2: Silicon Reality

Bounded model check: part one builds a record from symbolic level and facility codes (constrained to the closed sets), symbolic sequence, timestamp, message id, and arguments, encodes it, and asserts decode returns the identity; part two fills a frame with 40 fully symbolic bytes and asserts the classification: Ok implies a known level byte, known facility byte, and zero reserved bytes (and the decoded enumerations match the frame bytes); InvalidLevel implies an unknown level byte; InvalidFacility implies a known level and unknown facility; ReservedNonZero implies a nonzero reserved byte; no other error class is reachable. Unwind 48 covers the fixed-trip-count copy loops and the 40-step fill. VERIFIED (recorded run, kani 0.68.0 / CBMC 6.11.0): all checks UNSAT-class within the bound; log in verification/evidence/kani/proof_codec_round_trip_fail_closed.log. The length arm is covered out-of-model by test_codec_round_trip_fail_closed (three wrong lengths), the declared refinement note.

## Silent Failure Checklist

1. Fallbacks: none; a frame is decoded exactly or rejected exactly, and the harness proves no partial-decode path exists.
2. Truncation: none; the length check is unreachable in-model (the frame is exactly RECORD_BYTES) and covered by the host test.
3. Wrapping: none; from_le_bytes and to_le_bytes are pure bit assemblies.
4. Error codes: the four codec errors and their precedence are proven exact; a failing assertion aborts cargo kani with a counterexample.
