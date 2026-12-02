# civ-acpi test_rsdp_rejects_checksum_and_address_defects

Function ID: CS-d49 (domain CS)

## Tier 1: Beginner

Corrupts the checksum byte of each revision form and zeroes each address field in turn; every defect must produce its own named error. This pins the integrity gate and the two address defenses (nonzero RSDT always, required XSDT on the newer form).

## Tier 2: Silicon Reality

O(1) test runtime: five image constructions (the zero-address images remain checksum-correct by construction, so each assertion isolates the address arm) and five parses with exact-equality assertions. The checksum corruption is a single wrapping increment of the fixup byte.

## Silent Failure Checklist

1. Fallbacks: none; a zeroed address never falls back to another table.
2. Truncation: not exercised here.
3. Wrapping: the checksum corruption uses a wrapping increment so it stays in the byte domain.
4. Error codes: ChecksumFailed, ZeroAddress, MissingXsdtAddress asserted by exact equality.
