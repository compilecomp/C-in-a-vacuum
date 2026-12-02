# civ-vfs proof_path_parse_fail_closed

Function ID: CS-e21 (domain CS)

## Tier 1: Beginner

Machine-checked claim over every byte pattern up to the declared symbolic length: the path parser never crashes, accepts exactly what the documented grammar accepts, classifies every rejection with the exact documented arm against an independently reimplemented reference, and sets the absolute flag exactly from the leading separator byte. The reference walks the documented check order with separate control flow, so a harness equality is real evidence, not a tautology.

## Tier 2: Silicon Reality

Bounded model: one fully symbolic byte array with a symbolic length at or below the bound and an independent reference pass over the same slice; unwind bound 24. Proof-time only, excluded from all non-Kani builds by the cfg gate.

## Silent Failure Checklist

1. Fallbacks: none claimed; accept/reject and the rejection arm are both pinned exactly.
2. Truncation: the zero-length slice is inside the symbolic length range; the over-length grammar arms are unit-pinned instead of symbolic.
3. Wrapping: none exercised.
4. Error codes: the grammar arms pinned by exact equality against the reference classification.
