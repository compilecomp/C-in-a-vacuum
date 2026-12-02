# civ-pci test_bdf_and_offset_validation_rejects_out_of_range

Function ID: CS-d88 (domain CS)

## Tier 1: Beginner

The first fail-closed boundary an untrusted caller crosses: an out-of-range device number, an out-of-range function number, and misaligned or out-of-range offsets at both read widths through the typed access layer, plus the fixed human-readable text of those four errors. One legal top-of-range address round-trips its three fields, pinning the accepted edge.

## Tier 2: Silicon Reality

O(1) test runtime: constructor and validator calls with exact-equality assertions on the error enum and the Display strings; the offset probes cover the last legal word and dword offsets and both misalignment classes through the typed read layer itself, so the gate is exercised end to end.

## Silent Failure Checklist

1. Fallbacks: none; every rejection is asserted by exact equality.
2. Truncation: the out-of-range offsets are the scenario's targets.
3. Wrapping: none exercised.
4. Error codes: BadDevice, BadFunction, BadOffset, VendorAbsent asserted by exact equality, plus their Display strings.
