# proof_crash_store_bounded_and_fifo

Function ID: CS-b51 (domain CS)

## Tier 1: Beginner

A Kani harness proving the crash store: the stored length never exceeds capacity, an Ok record happens only below capacity and a CrashStoreFull refusal only at it with the refused counter incremented by exactly one, refusals leave the store contents unchanged, the drain order is exactly the record order, and every popped record carries its reason and token verbatim.

## Tier 2: Silicon Reality

Bounded model check: 10 nondeterministic record-or-pop operations (above the 8-record capacity, so the refusal arm is reachable) with reasons drawn from the full five-variant set through a symbolic selector and detail tokens over the full u64 range; a shadow FIFO of (reason, token) pairs tracks the store. The harness asserts the bound and live-length agreement after every step, the exact classification and counter accounting with a store-contents snapshot on refusal, the FIFO order and verbatim payloads on every pop, and exact emptiness after the drain. Unwind 16 covers the 10-step loops. VERIFIED (recorded run, kani 0.68.0 / CBMC 6.11.0): all checks UNSAT-class within the bound; log in verification/evidence/kani/proof_crash_store_bounded_and_fifo.log. PanicReason::from_u8 totality over the full u8 range is covered by test CS-c110, the declared refinement note.

## Silent Failure Checklist

1. Fallbacks: none; a record is stored or refused with the exact counter accounting, never silently dropped.
2. Truncation: none; reasons and tokens are stored and compared whole.
3. Wrapping: the refused counter is proven exact within the bound and saturates in the source; indices wrap modulo the constant capacity on guarded paths only.
4. Error codes: CrashStoreFull and its exact conditions are proven; no other failure is reachable.
