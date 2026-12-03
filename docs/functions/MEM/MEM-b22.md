# proof_coalesce_refusal_is_transactional

Function ID: MEM-b22 (domain MEM)

## Tier 1: Beginner

Kani proof harness: the coalesce's typed refusals are transactional. Over a split range, two refusal classes are exercised: a non-uniform range (one child's permissions replaced) and a partially unoccupied range (one child unmapped). Each refusal answers NotCoalescible, leaves every backing word unchanged, enqueues nothing, and leaves the accounting unchanged.

## Tier 2: Silicon Reality

Symbolic execution over a four-table arena with a concrete canonical aligned va and pa and symbolic validated flags; the setup operations' events are drained before each refusal so the no-new-event claim is exact; the setup mutations happen before the snapshot; unwind bound 2100 covers the snapshot loops. Registered in verification/proof-registry.json as MEM-b22; result UNVERIFIED (registered; pending the central run). A partial coalesce would be both a permission hazard and a stale-mapping hazard, so the refusal path is pinned as byte-identical.

## Silent Failure Checklist

1. Fallbacks: n/a; proof artifact (assertions, not error propagation).
2. Truncation: the whole-backing equality is the statement that nothing was partially folded.
3. Wrapping: the setup arithmetic uses the middle-child offset, far inside u64.
4. Error codes: the harness pins NotCoalescible for both refusal classes.
