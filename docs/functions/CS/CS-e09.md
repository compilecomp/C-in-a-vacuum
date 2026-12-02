# civ-acpi proof_madt_walk_terminates_exact

Function ID: CS-e09 (domain CS)

## Tier 1: Beginner

Machine-checked claim over a MADT whose four-byte entry region is fully symbolic: the walk never crashes, terminates with at most half the region in steps (every step consumes at least the two-byte header), skips unknown entry types without error, and accepts exactly when the region decomposes into whole unknown-typed entries (one four-byte entry or two two-byte entries); sub-header and overrunning lengths are rejected.

## Tier 2: Silicon Reality

Bounded model: one symbolic 48-byte image with fixed header, fixed fields, and a construction-time checksum fixup; the region's two entry headers are the symbolic decision points and the acceptance condition is stated directly in their terms; unwind bound sixty-four. On acceptance, the consumed length is asserted equal to the region, which is the exact-termination statement.

## Silent Failure Checklist

1. Fallbacks: the unknown-type skip is pinned as an explicit acceptance arm, not assumed.
2. Truncation: sub-header lengths, overrunning lengths, and the trailing-byte class are all inside the symbolic range.
3. Wrapping: none reachable; the walk arithmetic is a subtraction under the loop bound.
4. Error codes: BadLength and EntryOverrun are pinned by directional assertions; acceptance is pinned by the exact iff.
