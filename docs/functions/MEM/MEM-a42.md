# Slab::new

Function ID: MEM-a42 (domain MEM)

## Tier 1: Beginner

Builds a slab over a caller-provided byte backing store and metadata slice, validating every length exactly and threading the intrusive free list through the free slots' own bytes.

## Tier 2: Silicon Reality

Validation is O(1) (configuration recheck, checked u64 product, usize domain conversion, two exact length comparisons) and writes nothing until it passes. The build pass then writes one eight-byte little-endian link into each free slot and one metadata word per slot, O(capacity), fusing list construction with initialization the way the capability table does. The exact-length rule (not at-least) is deliberate: trailing slack would alias into later slot arithmetic, so a 512-byte object times a u32::MAX capacity classifies as BackingMismatch, never as a wrapped length.

## Silent Failure Checklist

1. Fallbacks: none; every rejection happens before the first write (pinned by the sentinel check in Kani harness MEM-b11).
2. Truncation: the required backing length is computed in u64 and converted with usize::try_from; Overflow rather than truncation on narrow hosts.
3. Wrapping: checked_mul on the widened product; overflow-shaped configurations classify as Overflow or BackingMismatch.
4. Error codes: InvalidArgument (configuration), Overflow (domain), BackingMismatch (either slice length); each pinned by test_config_validation_matrix.
