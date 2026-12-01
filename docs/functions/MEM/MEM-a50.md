# SlotBytes::write_u64_le

Function ID: MEM-a50 (domain MEM)

## Tier 1: Beginner

Writes an eight-byte little-endian u64 to a validated offset inside a slot's byte range, or a typed error.

## Tier 2: Silicon Reality

O(1): one checked offset addition, one bounds-checked mutable window lookup, eight shifts and byte stores. Bounds are validated before the first store, so a rejected write is byte-for-byte a no-op. This is the primitive behind every intrusive free-list link write; the write-bounds harness proves the writes stay inside the slot.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: the window is exactly eight bytes; short windows are refused before any store.
3. Wrapping: offset plus width is domain-checked first.
4. Error codes: Overflow (domain), InvalidArgument (bounds); both arms are hit directly by test_config_validation_matrix (the refused write asserted to store nothing), and the link-write path is proven in-bounds by Kani harness MEM-b10.
