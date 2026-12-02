# civ-acpi test_rsdp_rejects_signature_revision_truncation

Function ID: CS-d48 (domain CS)

## Tier 1: Beginner

Mutates a well-formed root pointer one field at a time: a corrupted signature, the undefined interim revision, and two truncation arms (a short old form and a new form cut before the extended header). Each mutation must produce its exact named error, proving the first trust gates classify deterministically.

## Tier 2: Silicon Reality

O(1) test runtime: three image constructions and four parse attempts with equality assertions against the error enum; the signature mutation is a single byte write and the truncations are slice copies. Each mutation isolates exactly one defect so the classification is unambiguous.

## Silent Failure Checklist

1. Fallbacks: none; every mutation must classify or the scenario fails.
2. Truncation: both truncation arms are the scenario's target (below the old form, and inside the new form).
3. Wrapping: none exercised.
4. Error codes: BadSignature, BadRevision, TruncatedHeader asserted by exact equality.
