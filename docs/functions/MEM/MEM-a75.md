# AddressSpace::split_leaf_at_depth

Function ID: MEM-a75 (domain MEM)

## Tier 1: Beginner

The shared demotion engine behind split_leaf_2m and split_leaf_1g. It resolves the leaf's slot, validates the leaf (a large entry of the named class with a class-aligned base), pre-validates the whole 512-entry child run while still read-only, allocates the fresh child table, queues exactly one Split event, fills all 512 children, and links the table in one store. Every failure releases the fresh table so the arena comes back byte-identical.

## Tier 2: Silicon Reality

O(target_depth) read-only walk, one allocation, one O(512) fill with per-entry checked arithmetic, O(1) enqueue and link; the abort path is one O(512) scrub. The whole-run pre-validation before the allocation is what makes the fill loop failure-free by construction: the flag gate and the run-top window check happen with zero mutations, so the only observable mutation is the final store. Child flags are the leaf's flags with only the PS placement moved to the child class, so no permission can widen. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the abort releases the unlinked table and the scrub restores exact bytes.
2. Truncation: a child run that would leave the encodable window is refused before any mutation.
3. Wrapping: checked_mul and checked_add in the child-run loop; the arms are fail-closed detectors, unreachable for a minted hierarchy.
4. Error codes: forwards the walk's and decode's classes; GranularityMismatch, InvalidEntry, InvalidFlags, ArenaExhausted, TlbFull as documented on the two public splits.
