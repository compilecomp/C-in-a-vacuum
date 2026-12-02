# Ipv4Header::emit

Function ID: NET-a06 (domain NET)

## Tier 1: Beginner

Writes the whole outbound datagram: the option-free header with its exact checksum, then the payload. Refuses two inconsistencies by rule: a buffer that cannot hold header plus payload, and a header whose total-length field disagrees with the bytes actually being written (the model never writes a length claim the bytes do not back).

## Tier 2: Silicon Reality

O(header plus payload): one header fold plus one payload copy; the length-consistency check runs before the capacity check, so a mis-declared header refuses before any write. Options-bearing inbound headers fail the length gate here by design (the outbound form is option-free).

## Silent Failure Checklist

1. Fallbacks: none; both refusal arms write nothing.
2. Truncation: the payload is copied whole or nothing; the declared total must equal the written bytes exactly.
3. Wrapping: the total is computed in usize and compared against the u16 field, so an oversized claim is the typed refusal rather than a wrap.
4. Error codes: BadTotalLength when the field disagrees with header plus payload; SliceTooShort for an undersized buffer.
