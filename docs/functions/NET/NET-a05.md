# Ipv4Header::emit_header

Function ID: NET-a05 (domain NET)

## Tier 1: Beginner

Writes the outbound option-free twenty-byte IPv4 header: version and header length, the caller's fields, both addresses, and a freshly computed exact header checksum stored in the checksum word order. A buffer below twenty bytes refuses with the truncation error and nothing is written.

## Tier 2: Silicon Reality

O(header): one fold pass over the written header with the checksum field zeroed, then ten fixed writes and the two-byte checksum store; the capacity gate precedes every write. The inbound checksum member is ignored by design: the outbound value is always recomputed through the same kernel the parse gate verifies with.

## Silent Failure Checklist

1. Fallbacks: none; an undersized buffer writes nothing.
2. Truncation: never truncates; the capacity check covers the fixed twenty-byte header or refuses.
3. Wrapping: none; fixed-width encodes with the u16 total length.
4. Error codes: SliceTooShort for a buffer below twenty bytes.
