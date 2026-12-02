# proof_cache_invalidation_fail_closed

Function ID: CS-e44 (domain CS)

## Tier 1: Beginner

The bounded proof that the cache fails closed: after a symbolic epoch-bump sequence below three, a probe of the previously filled key returns the typed stale error exactly (never the cached allow), the recompute against a rule-free policy refills the fresh default deny, and a second symbolic key's query always agrees with the live policy's evaluation. A revoked rule never serves an allow from the cache after invalidation.

## Tier 2: Silicon Reality

Kani bounded model: two-slot cache, one exact allow rule in the fill policy and none in the recompute policy, symbolic bump count masked below three, two query paths with evaluator scans; unwind ten.

## Silent Failure Checklist

1. Fallbacks: none; the stale arm is a typed error, never a served decision.
2. Truncation: the model bound is two cache slots and one invalidation window; larger capacities are pinned by the unit matrix.
3. Wrapping: the epoch bump count stays below the bound, so the wrap residual is out of model by declaration.
4. Error codes: CacheStale asserted as the exact post-invalidation probe arm.
