# UdpDatagram::compose

Function ID: NET-a10 (domain NET)

## Tier 1: Beginner

Builds an outbound UDP datagram: both ports, the exact length, the payload, and always a computed pseudo-header checksum covering the IPv4 addresses, the protocol, the length, and the whole datagram. A computed checksum of zero is stored as all-ones, because zero on the wire means not computed; a datagram over the u16 length ceiling or into a too-small buffer refuses with typed errors and nothing is written.

## Tier 2: Silicon Reality

O(payload): one fold over the zeroed datagram plus the fixed twelve-byte pseudo-header fold and one word sum, then the payload copy; the ceiling check runs before the capacity check. The checksum covers the addresses, so the outbound datagram carries the same anti-spoofing property the inbound verification enforces.

## Silent Failure Checklist

1. Fallbacks: none; both refusal arms write nothing.
2. Truncation: never truncates; the capacity check covers header plus payload exactly or refuses.
3. Wrapping: a computed zero checksum maps to the all-ones word by design (the classic substitution); verification accepts both zeros of the one's-complement domain.
4. Error codes: BadUdpLength above the u16 length ceiling; SliceTooShort for an undersized buffer.
