# Ipv4Header::parse

Function ID: NET-a04 (domain NET)

## Tier 1: Beginner

Reads an IPv4 header from untrusted bytes through seven gates in a fixed order: the slice covers the minimum twenty-byte header, the version is four, the header-length nibble is at least five words, the declared total length sits between the header length and the bytes actually handed over, the datagram is not a fragment, the protocol is one this stack consumes (ICMP or UDP), and the header checksum folds to all-ones. Only then do the addresses and fields decode, and the payload returned is exactly the declared window, never past the caller's slice.

## Tier 2: Silicon Reality

O(header length) dominated by the checksum fold; one field decode per gate before it. The containment check is the truncation-trust refusal: a length claim the bytes do not back is rejected. Options are skipped structurally (IHL above five) with no interpretation; value fields are little-endian and the checksum word big-endian per the crate's byte-order declaration.

## Silent Failure Checklist

1. Fallbacks: none; every gate fails closed with its named arm and nothing is returned.
2. Truncation: the payload never extends past the handed-over slice; trailing bytes beyond the declared length are ignored padding.
3. Wrapping: the header length derives from a u4 nibble times four, bounded at sixty; the total length is u16, so no arithmetic wraps.
4. Error codes: SliceTooShort, BadVersion, BadIhl, BadTotalLength, Fragmented, UnsupportedProtocol, ChecksumMismatch, in the documented order.
