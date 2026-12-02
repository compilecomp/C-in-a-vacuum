# test_udp_containment_and_pseudo_checksum

Function ID: NET-a20 (domain NET)

## Tier 1: Beginner

The UDP witness: both containment directions of the length field (below the header minimum, beyond the slice) and the truncation arm reject with the named errors; the absent (zero) checksum policy is explicit (present is a fact, absent is a fact, corruption is false verification); the compose-then-verify round trip over the pseudo-header checksum passes; and corruption detection fails the verification.

## Tier 2: Silicon Reality

Host-side test witness driving both BadUdpLength arms, the truncation arm, the optional-zero policy, the pseudo-header compose-verify round trip, and the corruption arm; the checksum paths stand on the kernel the harness NET-b01 proves symbolically.

## Silent Failure Checklist

1. Fallbacks: none; absent versus corrupted is observable, not conflated.
2. Truncation: the beyond-the-slice arm pins the containment boundary; the payload never extends past the handed-over bytes.
3. Wrapping: the computed-zero-to-all-ones substitution is asserted by the compose-verify round trip.
4. Error codes: SliceTooShort below the eight-byte header; BadUdpLength with the declared and available values.
