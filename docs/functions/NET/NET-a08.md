# IcmpEcho::emit

Function ID: NET-a08 (domain NET)

## Tier 1: Beginner

Writes an echo message (header plus payload) with a freshly computed exact whole-message checksum: the type and code, the identifier and sequence, the payload, then the checksum over everything with the field zeroed. A buffer that cannot hold header plus payload refuses with the truncation error and nothing is written.

## Tier 2: Silicon Reality

O(message length): one fold pass over the written message plus fixed writes and the payload copy; the capacity gate precedes every write. The inbound checksum member is ignored by design: the outbound value is always recomputed through the same kernel the parse gate verifies with.

## Silent Failure Checklist

1. Fallbacks: none; an undersized buffer writes nothing.
2. Truncation: never truncates; the capacity check covers header plus payload exactly or refuses.
3. Wrapping: none; fixed-width encodes.
4. Error codes: SliceTooShort when the buffer cannot hold header plus payload.
