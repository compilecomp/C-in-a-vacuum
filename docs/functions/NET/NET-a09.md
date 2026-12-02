# build_echo_reply

Function ID: NET-a09 (domain NET)

## Tier 1: Beginner

Builds the echo reply for a verified request: the reply IPv4 header swaps the two addresses, keeps every other request field, recomputes the length and checksum; the reply message sets the echo-reply type and code, preserves the identifier, sequence, and payload byte-for-byte, and recomputes its checksum. Nothing is invented: every reply byte comes from the verified request.

## Tier 2: Silicon Reality

O(reply size): one header fold, one message fold, one payload copy; the u16 length ceiling is a typed refusal. This is the reflection surface's chokepoint: the exact swap means a spoofed source reflects only to itself, and the anti-reflection and rate-limiting policy above it is the declared consumer.

## Silent Failure Checklist

1. Fallbacks: none; the two emit gates refuse with their typed errors and nothing is partially returned.
2. Truncation: the payload is copied whole into the reply; the length ceiling refusal precedes any write.
3. Wrapping: the reply total is computed in usize and checked against the u16 ceiling before the field is formed.
4. Error codes: BadTotalLength when the reply exceeds the u16 ceiling; SliceTooShort when the output cannot hold the reply.
