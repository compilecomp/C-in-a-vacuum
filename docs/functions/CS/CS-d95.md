# civ-pci test_msix_walk_terminates_and_detects_loops

Function ID: CS-d95 (domain CS)

## Tier 1: Beginner

Walks the capability chain through every termination and defect class: the bit-31 terminator and the empty head both return nothing found; a two-entry chain finds MSI-X with the decoded control word (entry count, masked state, BAR index, offset); a back-pointing three-entry chain reports the loop; misaligned and below-header next pointers are offset rejections; and an MSI-X entry at the space end whose table register would land past the space is an offset rejection.

## Tier 2: Silicon Reality

O(1) test runtime: seven fake-backend walks whose installed registers encode (identifier, next) pairs and, on the hit, the message-control word and table register; the loop arm installs a chain that revisits a position, so the step bound is what terminates it, and the at-end arm pins the u16 offset arithmetic at the space boundary.

## Silent Failure Checklist

1. Fallbacks: the terminators are documented wire values asserted as nothing-found, not silent defaults.
2. Truncation: the table-register-past-space arm is the scenario's target.
3. Wrapping: the capability-relative offset arithmetic is pinned at the space end.
4. Error codes: CapLoopDetected, BadOffset asserted by exact equality; nothing-found for the terminating walks.
