# civ-pci test_presence_classification_exact_boundary

Function ID: CS-d89 (domain CS)

## Tier 1: Beginner

Pins the presence rule at both sides of the all-ones boundary (the boundary value classifies absent; the value just below it and zero classify present), the header-type dispatch (device, bridge, and the reserved code, plus the multi-function flag bit), the category register's byte order, the absent-function scan rejection, and a full identity scan of a present function — once per multi-function flag state.

## Tier 2: Silicon Reality

O(1) test runtime: pure-function assertions plus two fake-backend scans; the absent function installs only the vendor register (proving the short-circuit reads nothing further), and the present functions install all four registers with the header byte packed in the high half of its word, matching real register packing.

## Silent Failure Checklist

1. Fallbacks: none; classification and scan outcomes are asserted exactly.
2. Truncation: the absent function has only its vendor register installed, proving nothing further is read.
3. Wrapping: none exercised.
4. Error codes: VendorAbsent asserted by exact equality.
