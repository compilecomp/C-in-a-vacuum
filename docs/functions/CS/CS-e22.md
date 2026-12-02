# civ-vfs proof_resolver_cycle_terminates

Function ID: CS-e22 (domain CS)

## Tier 1: Beginner

Machine-checked claim over a small node array whose parent and child links are fully symbolic u32 values (so forged out-of-bounds links and cycles are inside the space): the resolver either resolves exactly (in-bounds node, exact step count, hop count within the budget, parent chain ending at the mount root) or returns one of the declared typed walk or trail errors; no panic and no out-of-bounds array read anywhere in the space.

## Tier 2: Silicon Reality

Bounded model: four nodes with one symbolic child link and one symbolic parent link each, a fixed three-component absolute path containing a parent step, the root mount, and the shipped trail hop budget; unwind bound 56. Proof-time only, cfg-gated.

## Silent Failure Checklist

1. Fallbacks: none claimed; every outcome is a typed arm or an exact resolution.
2. Truncation: deeper node arrays are unit-pinned instead of symbolic.
3. Wrapping: none exercised; u32 links are compared, not computed with.
4. Error codes: NodeIndexInvalid, NoSuchEntry, MountEscape, CycleDetected, DepthExceeded pinned by the declared-set assertion.
