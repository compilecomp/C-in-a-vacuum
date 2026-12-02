# proof_evaluate_default_deny

Function ID: CS-e41 (domain CS)

## Tier 1: Beginner

The bounded proof that the evaluator is the default-deny contract: over symbolic access triples and symbolic rule sets of up to two rules, the decision equals the exact matching rule's bit when a rule matches and the default deny otherwise, checked against an independent reference the harness maintains itself; no allow is served without an exact allow rule, and no input panics.

## Tier 2: Silicon Reality

Kani bounded model: two-slot backing, symbolic rule count masked below the bound, one insert scan per rule, one evaluator scan, and one reference scan; unwind ten; CBMC explores the bounded rule-set space exhaustively.

## Silent Failure Checklist

1. Fallbacks: none; the model has no path to a non-exact decision.
2. Truncation: the model bound is two rules; larger rule sets are pinned by the unit matrix.
3. Wrapping: none exercised.
4. Error codes: duplicate inserts may be rejected; the reference tracks the accepted set exactly.
