# CacheFrontEnd::stats

Function ID: MEM-a115 (domain MEM)

## Tier 1: Beginner

The cross-slab aggregate statistics (ticket CEP-106): accumulates live, free, and capacity over every class slab and the fragmented-free metric (free slots stranded in partially occupied classes) with checked arithmetic; disabled classes contribute zeros; every accumulation refusal propagates instead of wrapping.

## Tier 2: Silicon Reality

O(class count); one checked addition per class per counter; host test target. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the values are the slab counters' exact sums.
2. Truncation: every enabled class is visited.
3. Wrapping: checked additions on all four accumulators.
4. Error codes: Overflow (unreachable within the construction ceilings; retained defense).
