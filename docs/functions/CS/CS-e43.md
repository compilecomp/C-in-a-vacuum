# proof_transition_no_escalation_without_rule

Function ID: CS-e43 (domain CS)

## Tier 1: Beginner

The bounded proof that transition authorization is exact pair membership: over symbolic request pairs and symbolic edge sets of up to two edges, the request is allowed exactly when the pair is an explicit edge, the granted label is the requested target, and the composed hop of two explicit edges is authorized only when the composed pair is itself an explicit edge (no ladder climbing, no bypass path).

## Tier 2: Silicon Reality

Kani bounded model: two-slot backing, symbolic edge count masked below the bound, one membership scan for the request, then triple-nested scans for the composed-hop property; unwind ten; CBMC explores the bounded edge space exhaustively.

## Silent Failure Checklist

1. Fallbacks: none; there is no derived, composed, or transitive grant path in the model.
2. Truncation: the model bound is two edges; longer chains are pinned by the unit matrix.
3. Wrapping: none exercised.
4. Error codes: unlisted pairs resolve to the denial arm; duplicate inserts are idempotent.
