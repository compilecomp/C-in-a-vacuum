# civ-acpi test_checksum_codec_round_trip_and_error_display

Function ID: CS-d56 (domain CS)

## Tier 1: Beginner

Checks the arithmetic kernel on known values (a summing-zero pair, a fixup that completes any sum, the empty slice), the field codecs round-trip every width and reject windows that cross the slice end in both directions, and every one of the ten error variants renders its fixed message.

## Tier 2: Silicon Reality

O(1) test runtime: scalar assertions over fixed byte arrays, one sixteen-byte codec scratch buffer with writes and reads at three non-overlapping offsets plus two out-of-bounds probes, and a ten-pair table-driven display check. Test-side Vec and formatting only; the code under test allocates nothing.

## Silent Failure Checklist

1. Fallbacks: the codecs return None at the boundary, asserted rather than silently clamped.
2. Truncation: the out-of-bounds read and write probes are the scenario's targets.
3. Wrapping: the fixup assertion uses wrapping negation, the same arithmetic the kernel uses.
4. Error codes: all ten Display strings asserted by exact equality.
