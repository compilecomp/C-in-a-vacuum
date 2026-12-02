# civ-pci test_registry_insert_duplicate_full_and_driver_match

Function ID: CS-d97 (domain CS)

## Tier 1: Beginner

The registry scenario: three inserts fill a three-slot store (the lookups reflect each), a duplicate address is rejected without changing the length, the fourth insert is the full rejection, out-of-range and unfound lookups return nothing, a record copy can carry a decoded window set — and the driver match is pinned in all its tiers: the exact tier wins regardless of table position, the class tier matches after it, a narrowed exact rule honors its category constraint, a narrowed rule with the wrong category and a wrong-maker table match nothing, and an empty table matches nothing.

## Tier 2: Silicon Reality

O(1) test runtime: one registry lifecycle with transactional length assertions after every rejection, one record-mutation round trip, and six match-table configurations with index-exact assertions; the duplicate insert reuses the first record verbatim so the address is the only variable.

## Silent Failure Checklist

1. Fallbacks: none; no-match is asserted as nothing-found and no default rule ever binds.
2. Truncation: the out-of-range slot lookup is the scenario's target (nothing found, never a panic).
3. Wrapping: none exercised.
4. Error codes: DuplicateDevice, RegistryFull asserted by exact equality.
