# civ-boot test_page_plan_rejects_canonical_alignment_wx_and_overlap

Function ID: CS-d14 (domain CS)

## Tier 1: Beginner

Attacks the plan gate one intent at a time: an address in the canonical hole, a range crossing the hole, a range passing the top of the address domain, a misaligned address, length, and physical base, a mapping both writable and executable (with and without read), and two overlapping mappings must each fail with the exact named error, while an empty mapping over the same address as a real one stays valid.

## Tier 2: Silicon Reality

O(1) test runtime: nine intent lists and ten build attempts with exact-equality assertions; the hole-crossing arm starts one page below the hole so only the range-end law can reject it, and the beyond-top arm uses the highest page with a two-page length so the domain-limit comparison is the only failing check.

## Silent Failure Checklist

1. Fallbacks: none; a rejected intent list yields no plan.
2. Truncation: not applicable (fields, not bytes).
3. Wrapping: the domain-top arm probes the u128 range-end comparison at the address-space ceiling.
4. Error codes: MapNotCanonical (three classes), MapNotAligned (three classes), WxViolation (two classes), MapOverlap asserted by exact equality.
