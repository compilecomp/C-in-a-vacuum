# civ-pci test_bridge_windows_decode_granularity_and_triplet

Function ID: CS-d93 (domain CS)

## Tier 1: Beginner

Pins the bus-number rule at its boundaries (legal shapes including a full-span window, and the equal, inverted, and backward triples as rejections), the memory window decode with its one-megabyte granularity and its disabled state, the I/O window decode with its four-kilobyte granularity and its capability gate (a bridge without the 32-bit I/O capability decodes its window closed), the closed-window constructor, and the record constructor's own triple validation.

## Tier 2: Silicon Reality

O(1) test runtime: pure decode assertions with granularity masks (the base aligned and the limit filled) and record-constructor round trips; the disabled arms use a base above the limit so the closed state is decoded from the registers, not defaulted.

## Silent Failure Checklist

1. Fallbacks: a window without the capability nibble or with a base above its limit decodes closed — a documented decoded state, asserted here rather than silently defaulted.
2. Truncation: not exercised here.
3. Wrapping: none exercised.
4. Error codes: BridgeWindowInvalid (the triples and the record constructor) asserted by exact equality.
