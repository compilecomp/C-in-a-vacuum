# proof_line_id_fail_closed

Function ID: CS-b34 (domain CS)

## Tier 1: Beginner

Kani harness proving any u64 line identifier either resolves to exactly one of the live lines or fails closed with a typed classification, and that after unregister the retired identifier never resolves through any operation while its slot-reuse successor is a distinct identifier.

## Tier 2: Silicon Reality

Bounded model check over a two-slot table, two deferred slots, one unregister, and a forged symbolic identifier over the full u64 space; unwind 16. The retired identifier is probed across lookup, raise, set_affinity, mask, enable, and enter_nesting; the successor is asserted distinct in raw value while reusing the slot; the forged arm is classified exhaustively (only the live identifiers may resolve). VERIFIED (recorded cargo kani run 2026-12-01, 2 vCPU/4 GiB: 1002 checks, 0 failed).

## Silent Failure Checklist

1. Fallbacks: none; every assertion is a required property.
2. Truncation: none; the model bound (two slots, one unregister) is declared in the registry entry.
3. Wrapping: the u32 generation wrap residual (2^32 unregisters) is declared in the crate docs and excluded from the bound.
4. Error codes: unexpected error classes panic the harness (broken precondition); property violation aborts cargo kani.
