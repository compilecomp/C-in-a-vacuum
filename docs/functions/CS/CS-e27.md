# proof_journal_replay_crash_consistent

Function ID: CS-e27 (domain CS)

## Tier 1: Beginner

A machine-checked argument that recovery honors the commit marker exactly: with one transaction whose COMMIT record is written only on the non-crash arm of a symbolic bit, recovery replays exactly the committed writes (byte-exact payloads, exact report accounting), discards the partial transaction leaving the data area untouched, repairs the region to the empty journal, and is byte-identical idempotent when run twice.

## Tier 2: Silicon Reality

Kani bounded model check: a 640-byte backing (64-byte blocks, a four-record region), BEGIN plus two WRITE records with fully symbolic 64-byte payloads against two data-region targets, one symbolic crash bit; unwind 352; proof-time only, excluded from kernel builds by cfg(kani).

## Silent Failure Checklist

1. Fallbacks: none; both arms assert exact outcomes and full-backing equality for idempotence.
2. Truncation: whole-block image equality witnesses; no partial reads.
3. Wrapping: the sequence floor assertions run within the monotonic domain.
4. Error codes: no typed errors asserted; recovery must succeed on both arms of the crash bit.
