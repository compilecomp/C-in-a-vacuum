# civ-block proof_completion_validation_fail_closed

Function ID: CS-e17 (domain CS)

## Tier 1: Beginner

Machine-checked claim over the complete identifier space crossed with the complete status-word space, with one live request: a completion is accepted exactly when the identifier is the live minted one and the word decodes, retiring exactly that request with its fields; every other pair rejects with the exact classified error (status, unknown, or stale) and a byte-identical queue; and the duplicate-before-drain and stale-after-drain rejections hold with zero mutation.

## Tier 2: Silicon Reality

Bounded model: the phase-one queue takes a fully symbolic u64 identifier and u16 status word (exhaustive over both domains) against one live request over four-entry backings; the phase-two queue walks the valid-identifier lifecycle through complete, duplicate, drain, and stale; unwind bound twelve.

## Silent Failure Checklist

1. Fallbacks: none claimed; the classification is asserted variant-exact.
2. Truncation: the exhaustive identifier space includes the dirty-high-bit values, so the anti-truncation rejection is inside the model.
3. Wrapping: not reachable; the checks compare values rather than compute with them.
4. Error codes: InvalidStatus, UnknownCompletion, StaleCompletion, and DuplicateCompletion are pinned by the exact classification oracle.
