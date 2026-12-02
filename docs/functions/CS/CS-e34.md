# civ-syscall proof_errno_mapping_injective

Function ID: CS-e34 (domain CS)

## Tier 1: Beginner

Machine-checked claim over the symbolic space of distinct error-variant pairs: the two mapped wire numbers always differ, both always lie inside the documented block, and each always equals the exact documented constant of its variant. Two different error classes can never share a wire number, and the table cannot silently drift from its constants.

## Tier 2: Silicon Reality

Bounded model: the nine-variant selector space with fully symbolic UnknownNumber payloads, distinct-selector pairs only; unwind 12; the mapping is one match over constants, so the proof state space is small.

## Silent Failure Checklist

1. Fallbacks: none claimed; injectivity, block membership, and table equality are pinned exactly.
1. Truncation: none; values are 32-bit constants compared directly.
1. Wrapping: none; constants only.
1. Error codes: the whole errno block is the pinned artifact; the UnknownNumber payload's shared value is the documented class-identity contract.
