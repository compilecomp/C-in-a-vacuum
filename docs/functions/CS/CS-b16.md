# proof_tls_bounded_and_exact

Function ID: CS-b16 (domain CS)

## Tier 1: Beginner

A Kani harness proving the bounded thread-local storage model: distinct keys read back exactly, the fifth distinct key is refused with a typed error and no mutation, replacement works on a full array, and removal restores capacity.

## Tier 2: Silicon Reality

Bounded model check over a 4-slot table, one spawned thread, five pairwise-distinct symbolic keys and symbolic values; unwind 16. Pins exact set/get round-trips, TlsFull exactly at the TLS_PAIR_CAPACITY bound with entry identity on refusal, TlsKeyAbsent for never-written and removed keys, and the remove-then-set capacity restoration. Result: VERIFIED in the recorded central run 2026-12-01 (kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB; 0 of 925 failed; log verification/evidence/kani/proof_tls_bounded_and_exact.log).

## Silent Failure Checklist

1. Fallbacks: none; every assertion is a required property.
2. Truncation: keys and values are the full u64 space.
3. Wrapping: none.
4. Error codes: expect failures panic the harness (broken precondition); property violation aborts cargo kani with a counterexample.
