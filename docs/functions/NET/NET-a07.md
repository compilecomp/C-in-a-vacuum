# IcmpEcho::parse

Function ID: NET-a07 (domain NET)

## Tier 1: Beginner

Reads an ICMP echo message from untrusted bytes through three gates in a fixed order: at least the eight-byte echo header, the type is echo request or echo reply (anything else is a typed refusal, not an interpretation), and the whole message (header plus payload, exactly the slice handed over) folds to all-ones under the one's-complement checksum. Only then do the identifier and sequence decode, with the payload slice behind the header.

## Tier 2: Silicon Reality

O(message length) dominated by the whole-message fold; one field decode per gate before it. The checksum field is big-endian in the checksum word order; identifier and sequence are little-endian. A nonzero code on an inbound echo is preserved as data, not rejected.

## Silent Failure Checklist

1. Fallbacks: none; every gate fails closed with its named arm and nothing is returned.
2. Truncation: the payload is the exact bytes behind the header inside the handed-over slice; the checksum covers exactly that slice.
3. Wrapping: none; fixed-width fields.
4. Error codes: SliceTooShort, UnsupportedType for types outside echo request and reply, ChecksumMismatch for a folded sum other than all-ones.
