# civ-syscall proof_capability_gate_no_bypass

Function ID: CS-e33 (domain CS)

## Tier 1: Beginner

Machine-checked claim over every possible 64-bit capability token with a symbolic operation: the gate allows exactly the live handles of the required class, every other token classifies to exactly the typed denial arm (null, missing slot, wrong class, stale generation), and the capability view is byte-identical after the check. A forged or stale bit pattern can never pass as authority.

## Tier 2: Silicon Reality

Bounded model: the full symbolic u64 token space, all eleven operations selected symbolically, a two-slot view (one file-read slot, one memory-map slot) with distinct live generations; unwind 16; larger views and duplicate-class slots are unit-pinned.

## Silent Failure Checklist

1. Fallbacks: none claimed; the allow iff and the no-mutation snapshot equality are pinned exactly.
1. Truncation: none; the token decode is asserted through the reference classification over the whole value.
1. Wrapping: none exercised (decode arithmetic cannot wrap).
1. Error codes: CapabilityMissing and CapabilityStale, each pinned by reference equality over the whole token space.
