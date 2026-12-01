# test_error_display_and_constants

Function ID: CS-c81 (domain CS)

## Tier 1: Beginner

A test that every error variant renders its fixed diagnostic string and the architecture constants (256 vectors, 32 reserved low, the 0x80 syscall vector, 33 reserved, nesting bound 32, storm threshold 1024, 4 bitmap words) hold, and the identifier packing round-trips.

## Tier 2: Silicon Reality

Pins the diagnostic strings byte for byte against the taxonomy (the longest is 49 bytes), the architecture facts against the x86-64 vector-space contract, and the slot-plus-generation packing against a known raw value 0x89AB_CDEF_0123_4567 in both directions.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: the packing round trip pins the u32 slot and generation halves of the u64 identifier.
3. Wrapping: none.
4. Error codes: the display strings under test are the error-code surface itself.
