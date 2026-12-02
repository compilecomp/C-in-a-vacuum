# civ-acpi parse_rsdp

Function ID: CS-d42 (domain CS)

## Tier 1: Beginner

Validates the root pointer structure firmware hands the kernel: the eight-character signature, the revision that selects the old 20-byte form or the newer 36-byte form, the checksum over the selected form, and the physical addresses of the table directories the kernel will walk next. The older form must carry a nonzero RSDT address; the newer form must additionally carry a nonzero XSDT address. The undefined middle revision fails closed, and OEM fields are covered by the checksum but deliberately not interpreted.

## Tier 2: Silicon Reality

O(1): two signature comparisons, one revision dispatch, one checksum window of at most 36 wrapping u8 additions, and three bounds-checked field reads. Branch shape is one two-way revision dispatch with the interim-revision refusal between the arms; constant memory, no allocation. The model applies one checksum per revision (20 or 36 bytes); the real firmware port additionally validates the legacy 20-byte checksum in the newer path (ticket CEP-126).

## Silent Failure Checklist

1. Fallbacks: none; a rejected root pointer yields no addresses at all.
2. Truncation: a slice too short for the selected revision form fails closed as TruncatedHeader before the checksum is attempted.
3. Wrapping: the checksum window uses wrapping u8 addition; address fields are consumed verbatim with no masking.
4. Error codes: TruncatedHeader, BadSignature, BadRevision, ChecksumFailed, ZeroAddress (RSDT), MissingXsdtAddress (XSDT), in the documented dispatch order.
