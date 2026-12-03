# CacheFrontEnd::new

Function ID: MEM-a111 (domain MEM)

## Tier 1: Beginner

Constructs the per-class cache front end (ticket CEP-106): validates the per-class capacity table (the handle ceiling, at least one enabled class), computes the exact arena and metadata sums with checked arithmetic, refuses any mismatched length in either direction, and carves the arena and metadata into one Slab per enabled class with zero-capacity classes disabled (class-full by construction).

## Tier 2: Silicon Reality

O(class count) validation plus the per-class free-list builds; allocation-free; host test target. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; a mismatched or all-disabled geometry is a typed refusal before any write.
2. Truncation: the exact-sum rule (not at-least) keeps no slack bytes that could alias into class arithmetic.
3. Wrapping: checked multiplication and addition on every class region and total.
4. Error codes: InvalidArgument, BackingMismatch, Overflow.
