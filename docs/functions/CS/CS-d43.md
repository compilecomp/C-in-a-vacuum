# civ-acpi parse_table_dir

Function ID: CS-d43 (domain CS)

## Tier 1: Beginner

Reads the table of contents firmware provides (XSDT or RSDT): the signature picks the entry width, the shared header gate runs, the entry area must be an exact whole multiple of that width, and every listed table address must be nonzero. The exact entry count is returned together with the addresses written into caller-provided storage; nothing is written before the caller backing is proven large enough.

## Tier 2: Silicon Reality

O(declared length) for the header checksum plus O(entry count) extraction with one bounds-checked field read per entry; the entry loop advances a running offset by the entry size (four or eight bytes) so the arithmetic cannot overflow within the validated length. Branch shape: one signature dispatch, one whole-multiple modulo check, one capacity check, one linear loop with a zero-address test per iteration; constant memory beyond the caller's backing.

## Silent Failure Checklist

1. Fallbacks: none; a malformed directory returns no entries and the backing is never partially filled beyond validated entries.
2. Truncation: a slice shorter than the header fails closed before the signature is read; a declared length beyond the slice fails in the header gate.
3. Wrapping: the length subtraction uses saturating arithmetic and the offset advance is additive under the validated bound; no wrap is reachable.
4. Error codes: TruncatedHeader, BadSignature, BadLength, BadRevision, ChecksumFailed (from the header gate), ZeroAddress, BackingTooSmall, in fixed order.
