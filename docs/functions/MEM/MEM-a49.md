# SlotBytes::read_u64_le

Function ID: MEM-a49 (domain MEM)

## Tier 1: Beginner

Reads an eight-byte little-endian u64 from a validated offset inside a slot's byte range, or a typed error.

## Tier 2: Silicon Reality

O(1): one checked offset addition, one bounds-checked window lookup, eight byte loads with shifts and ORs. The explicit byte loop (rather than from_le_bytes with copy_from_slice) keeps the access pattern visible to the write-bounds proof and independent of memcpy modeling. The encoding is little-endian by crate contract; the loop composes the value so host endianness is irrelevant.

## Silent Failure Checklist

1. Fallbacks: none; out-of-bounds offsets are refused, never clamped.
2. Truncation: the window is exactly eight bytes; short windows are refused with InvalidArgument.
3. Wrapping: offset plus width is checked against the usize domain first, so Overflow is typed rather than wrapped.
4. Error codes: Overflow (domain), InvalidArgument (bounds); both arms are hit directly by test_config_validation_matrix, and the in-bounds path runs on every free-list read in Kani harnesses MEM-b07 and MEM-b10.
