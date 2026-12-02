# civ-acpi test_table_dir_rejects_malformed_lengths

Function ID: CS-d51 (domain CS)

## Tier 1: Beginner

Rewrites the declared length of a well-formed directory to each hostile value (an odd non-multiple, a below-header value, a beyond-slice value) and re-fixes the checksum over the new window so the length arm is the only defect; then breaks the revision, the signature, the checksum, and the slice length in turn. Every mutation must produce its exact named error.

## Tier 2: Silicon Reality

O(1) test runtime: seven table constructions and seven parses; the declared-length helper re-fixes the checksum window so no two arms compete (the below-header and beyond-slice arms fail before the checksum runs, making them order-independent). The signature mutation targets a byte that actually differs from the expected value.

## Silent Failure Checklist

1. Fallbacks: none; a hostile length never yields a partial count.
2. Truncation: the below-header, beyond-slice, and short-slice arms are the scenario's targets.
3. Wrapping: the checksum corruption uses a wrapping increment.
4. Error codes: BadLength (three classes), BadRevision, BadSignature, ChecksumFailed, TruncatedHeader asserted by exact equality.
