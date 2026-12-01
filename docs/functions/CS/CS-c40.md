# test_migration_tls_and_context

Function ID: CS-c40 (domain CS)

## Tier 1: Beginner

Checks affinity migration and its refusals, the bounded TLS model's exact round-trip, replacement, exhaustion, and removal, and the context token's validity across the lifecycle, including the terminal-state refusals and the destroy scrub.

## Tier 2: Silicon Reality

O(1) per step over a four-slot table: migration assertions with transactionality, four distinct TLS keys plus the fifth-refusal with entry-identity, replacement and removal semantics, context-token validity across admit, dispatch, block, and wake, and the terminal refusals for migration and TLS writes with the destroy scrub (StackMissing, TlsKeyAbsent, zeroed accounting).

## Silent Failure Checklist

1. Fallbacks: none; every operation is asserted to an exact outcome.
2. Truncation: none.
3. Wrapping: none; the TLS capacity bound is exercised exactly at the fifth distinct key.
4. Error codes: InvalidArgument for the zero mask, IllegalTransition for terminal migration and terminal TLS writes, TlsFull at the capacity bound, TlsKeyAbsent for absent keys, StackMissing after destroy.
