# civ-pci match_driver

Function ID: CS-d87 (domain CS)

## Tier 1: Beginner

Decides which driver rule binds one device record, deterministically: a first pass scans the rule table in order for the first exact rule (same maker and model, plus the rule's optional category constraint when it names one); a second pass scans in order for the first maker-plus-category rule (model is a wildcard). A rule with neither a model nor a category never matches, so an over-broad rule cannot silently bind every device of a maker. The same record and table always bind the same rule.

## Tier 2: Silicon Reality

O(rules): at most two in-order scans with one or two comparisons and an optional-constraint evaluation per rule; constant memory, no allocation, no state; the two-pass exact-then-class order is the documented determinism, so the binding decision is reproducible and testable.

## Silent Failure Checklist

1. Fallbacks: none; no-match is an explicit nothing-found outcome, not a default rule.
2. Truncation: not applicable: the rule table is caller-owned kernel data consumed by value.
3. Wrapping: none; the scan indexes are compared against the table length.
4. Error codes: no typed error; the fail-closed wildcard rule (model and category both absent never matches) is the guard.
