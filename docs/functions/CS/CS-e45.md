# proof_audit_fifo_bounded

Function ID: CS-e45 (domain CS)

## Tier 1: Beginner

The bounded proof of the evidence trail: over a capacity-two ring loaded with a symbolic count of appends up to four with fully symbolic classes and labels, the occupancy equals the append count clamped to the capacity, the drained stream is exactly the newest survivors in append order with classes, labels, and sequences on the monotone progression, the exhausted ring fails closed, and the next append continues the progression without reusing a drained value.

## Tier 2: Silicon Reality

Kani bounded model: capacity-two ring, four witness arrays, symbolic append count masked below the bound, one drain loop over the survivors; unwind ten; the sequence arithmetic stays far below the u32 wrap by the append bound.

## Silent Failure Checklist

1. Fallbacks: none; every drain position is asserted against the exact witness.
2. Truncation: the model bound is four appends into two slots; deeper overwrite is pinned by the unit matrix.
3. Wrapping: the append bound keeps sequences unwrapped; the wrap residual is documented, not modeled.
4. Error codes: AuditEmpty asserted on the exhausted ring.
