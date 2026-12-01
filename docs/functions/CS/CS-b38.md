# civ-exn Kani proof_page_fault_round_trip

Function ID: CS-b38 (domain CS)

## Tier 1: Beginner

The Kani harness that proves the page-fault codec is exact: for every
u32 error code, decoding and re-encoding reproduces exactly the modeled
five bits of the original; unknown_bits reports exactly the discarded
bits; every decoded boolean equals its modeled bit; and every one of the
32 modeled bit patterns round-trips with no loss.

## Tier 2: Silicon Reality

The harness builds a symbolic u32 with kani::any and asserts the masked
equivalence (encode(decode(code)) equals the code under the modeled
mask), the unknown-bits equality, and the five bit-level decode
agreements; a second symbolic value constrained to the modeled mask proves
the exact round trip over all 32 patterns. The unwind bound is 8; the
codec is branch-free bit work. The modeled bits and their meanings follow
Intel 64 and IA-32 Architectures Software Developer's Manual, Volume 3,
Chapter 6, "Interrupts and Exceptions"; bits 5 and above are
model-unknown by declaration, and the proof states the round trip modulo
the mask rather than pretending the model knows those bits (ticket
CEP-115). The property matters because bit-position drift between decode
and encode silently changes fault semantics; the proof makes drift a
counterexample. The host test test_page_fault_decode_bits_and_round_trip
sweeps the same 32 patterns for regression runs without Kani.

## Silent Failure Checklist

1. Fallbacks: none; every u32 decodes and re-encodes; no pattern is refused or substituted.
2. Truncation: declared and proven: bits 5..31 are masked, unknown_bits returns them exactly, and the round-trip property is stated modulo the mask.
3. Wrapping: none; the codec is bit operations only.
4. Error codes: none; decode and encode are total.
