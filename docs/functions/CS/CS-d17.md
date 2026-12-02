# civ-boot test_taxonomy_display_pins_every_variant

Function ID: CS-d17 (domain CS)

## Tier 1: Beginner

The one middle scenario: every one of the twenty-seven error variants must render its exact fixed message (the diagnostic surface the boot error handler prints), and the composed happy flow must work end to end, from a minimal one-segment image loading into a small window to a classified disjoint three-region map handing off with exact usable counts, byte sums, per-region kinds, and tag round-trips.

## Tier 2: Silicon Reality

O(1) test runtime: a twenty-seven-pair display table driven by one loop, one image construction, one load, and one handoff with twelve scalar assertions; the table pins the messages against drift (the longest is forty-eight bytes), and the flow covers the entry and top propagation from loader to handoff.

## Silent Failure Checklist

1. Fallbacks: none under test; acceptance is asserted, not assumed.
2. Truncation: not exercised here (the rejection scenarios own those arms).
3. Wrapping: none exercised.
4. Error codes: all twenty-seven Display strings asserted by exact equality; any load or handoff error fails the scenario.
