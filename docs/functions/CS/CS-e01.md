# civ-boot proof_elf_header_validation_total

Function ID: CS-e01 (domain CS)

## Tier 1: Beginner

Machine-checked claim over a fully symbolic ELF64 header (magic, class, byte order, type, machine, entry, table offset, and count) in a fixed-length image with a two-entry table: parsing never crashes, acceptance holds exactly when every documented identity condition holds, every rejection lands inside the closed header error set, and every accepted field round-trips. The acceptance condition is recomputed from the raw symbolic values, not from the parser's result.

## Tier 2: Silicon Reality

Bounded model: one symbolic 176-byte image, one four-iteration magic scan, seven symbolic scalars, and one u128 containment oracle; unwind bound thirty-two. Proof-time only, excluded from all non-Kani builds by the cfg gate.

## Silent Failure Checklist

1. Fallbacks: none claimed; the iff is exact.
2. Truncation: the short-image arm is outside this model (fixed image length) and is covered by the adversarial unit matrix.
3. Wrapping: the containment oracle computes the table end in u128 so the checked u64 arithmetic's rejection boundary is exact at the domain top.
4. Error codes: the nine header variants are pinned as the closed rejection set by the matches! assertion.
