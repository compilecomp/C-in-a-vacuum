# proof_message_transfer_once

Function ID: CS-e40 (domain CS)

## Tier 1: Beginner

A machine-checked argument that a message is never duplicated or lost: across every interleaving of up to four symbolic send and receive actions, the count of the payload across the sender's slot, the queue, and the delivered set stays exactly one; a refused send puts the message back, and after draining, exactly the accepted count was delivered.

## Tier 2: Silicon Reality

Kani bounded model check: a single symbolic payload, an Option source as the ownership witness, the conservation law asserted per step and after the bounded drain; capacity two (at most one in flight by construction, so overflow is out of this harness's space and covered by the capacity harness); unwind eight; proof-time only.

## Silent Failure Checklist

1. Fallbacks: none; refused sends hand the message back.
2. Truncation: none.
3. Wrapping: queue-side u32 discipline.
4. Error codes: QueueEmpty on the drained queue; denials are unreachable on live bound tokens and asserted so.
