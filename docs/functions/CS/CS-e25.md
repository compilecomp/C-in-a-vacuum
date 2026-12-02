# civ-vfs proof_mount_longest_prefix

Function ID: CS-e25 (domain CS)

## Tier 1: Beginner

Machine-checked claim over bounded symbolic paths of a four-symbol alphabet against a fixed three-mount table (root, alpha, beta, inserted in identifier order): the lookup selects exactly the mount an independent reference selects, with the exact subpath offset and count, the winning prefix matching the path component-for-component up to the offset, and relative paths failing closed; parse failures inside the bounded alphabet are exactly the empty-component arm.

## Tier 2: Silicon Reality

Bounded model: the fixed three-mount table with shared identifier constants, six fully symbolic bytes over the alphabet with a symbolic length, and one component comparison in the reference oracle; unwind bound 30. Proof-time only, cfg-gated.

## Silent Failure Checklist

1. Fallbacks: none claimed; the winner is unique by the insertion rule and asserted exactly.
2. Truncation: not exercised here; paths beyond the bounded alphabet are unit-pinned.
3. Wrapping: none exercised.
4. Error codes: NotAbsolute pinned by the relative-path assertion; EmptyComponent pinned by the parse-failure equality.
