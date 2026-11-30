# proof_salt_isolates_handles

Function ID: CS-c13 (domain CS)

## Tier 1: Beginner

A Kani harness proving a handle exported under one process's salt never decodes to itself under another process's salt when the salts differ.

## Tier 2: Silicon Reality

Bounded model check over a 4-slot table, two created processes with symbolic nonzero salts, and a symbolic raw handle: same-salt round-trips are exact, and (raw ^ a) ^ b == raw is proven impossible for a != b, which is exact over the full u64 space (XOR cancellation). Pins the encoding-level isolation property of ticket CIV-3's scope; whether a decoded value is a live capability remains the capability table's fail-closed lookup. Evidence class E2.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none; the XOR-cancellation argument is exact over u64, not sampled.
3. Wrapping: none.
4. Error codes: expect failures panic the harness (broken precondition); property violation aborts cargo kani.
