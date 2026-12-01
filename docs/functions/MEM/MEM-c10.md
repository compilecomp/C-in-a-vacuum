# test_zero_poison_and_hook_semantics

Function ID: MEM-c10 (domain MEM)

## Tier 1: Beginner

A test that verifies zero-on-alloc clears every slot byte, poison-on-free fills the freed body with 0xAA behind the link, both modes stay off when off, and the constructor and destructor hooks run in order with transactional rollback.

## Tier 2: Silicon Reality

Zero mode is checked byte-by-byte through the validated slot accessor; poison mode is checked in the backing store after block scope ends (link bytes 0..8 decode to the next head, body bytes 8..32 are the pattern and have overwritten the destructor hook's marker); the no-zero case pins that the slab-written link surfaces in the first eight bytes while prior body bytes surface beyond them (the documented residual of the off mode). The hook scenarios pin marker visibility, verbatim error propagation, control-state equality after rollback, the generation advance that closes the rolled-back epoch, and the finalize-before-release ordering: the destructor marker is written beyond the link bytes, so with poison on the pattern overwrites it and with poison off it survives in the backing store next to the release path's link write.

## Silent Failure Checklist

1. Fallbacks: none; the off-mode assertions pin that no mode acts when disabled.
2. Truncation: poison checks are per-byte across the full slot body.
3. Wrapping: none.
4. Error codes: the failed hook propagates its own InvalidArgument verbatim after rollback.
