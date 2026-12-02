# ArpFrame::parse

Function ID: NET-a02 (domain NET)

## Tier 1: Beginner

Reads an address-resolution frame, but only if it is exactly the one fixed shape this stack speaks: twenty-eight bytes, Ethernet hardware, IPv4 protocol, six-byte hardware addresses, four-byte protocol addresses, and a request or reply operation. The length and shape are checked in a fixed order before any address is copied; anything else fails with a typed error naming which constant was wrong.

## Tier 2: Silicon Reality

O(1): two length compares (short then long), four layout compares, one operation decode, four fixed address copies; every read happens after the exact-length gate. Deterministic error order: SliceTooShort, BadArpLayout(FrameLength), HardwareType, ProtocolType, HardwareLen, ProtocolLen, then UnsupportedOp.

## Silent Failure Checklist

1. Fallbacks: none; a wrong dialect or shape fails closed with the named arm, never an interpretation.
2. Truncation: short frames reject before any read; long frames reject as the frame-length arm, so trailing pad bytes are not silently ignored.
3. Wrapping: none; fixed-width fields with exact offsets.
4. Error codes: SliceTooShort, BadArpLayout with the violated-check sub-arm and offending value, UnsupportedOp for operations outside request and reply.
