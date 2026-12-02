# proof_dir_lookup_insert_exact

Function ID: CS-e30 (domain CS)

## Tier 1: Beginner

A machine-checked argument that the directory is exact: over every symbolic padded name (one to sixteen nonzero bytes, zeros only as the pad suffix) on a one-entry block, insert succeeds exactly when no active entry holds the name (a duplicate is the typed transactional rejection), lookup resolves exactly the active entries and nothing else, removal deactivates the entry so the name stops resolving, the freed slot is reused by a later insert, and a third insert into the full block is the typed transactional rejection.

## Tier 2: Silicon Reality

Kani bounded model check: a two-slot 64-byte block over the proof geometry, one concrete active entry, one symbolic name field with a symbolic length, an independent active-name reference the shipped insert must agree with, and the concrete follow-up names for the capacity and reuse arms; unwind 32; proof-time only.

## Silent Failure Checklist

1. Fallbacks: none; both rejection arms assert typed errors with byte-identical blocks.
2. Truncation: the name shape is bounded by the fixed sixteen-byte field.
3. Wrapping: none; fixed-width entry fields.
4. Error codes: NameDuplicate and DirFull asserted exact with no mutation; lookup's None is asserted for removed names.
