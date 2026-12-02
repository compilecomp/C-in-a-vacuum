# civ-block proof_enqueue_dequeue_conservation

Function ID: CS-e16 (domain CS)

## Tier 1: Beginner

Machine-checked claim over four fully symbolic valid requests in a four-entry queue: what is enqueued in order pops in order with identical fields, every dispatched request carries a pairwise distinct identifier, a fifth request against the full ring is refused with the typed capacity error and a byte-identical queue state, and a further pop from the drained ring is refused the same transactional way.

## Tier 2: Silicon Reality

Bounded model: four-entry backings, symbolic fields masked into the valid windows (address below eight, count one-to-four, deadline below sixteen), two full-state snapshot comparisons, and a pairwise identifier scan; unwind bound twelve. Proof-time only, cfg-gated.

## Silent Failure Checklist

1. Fallbacks: none claimed; conservation and transactionality are the asserted properties.
2. Truncation: not modeled here (whole records are compared).
3. Wrapping: the masked windows keep the geometry inside the u64 domain; the sequence and generation residuals are outside the four-entry bound.
4. Error codes: QueueFull and SubmissionEmpty are pinned by exact equality with state-equality witnesses.
