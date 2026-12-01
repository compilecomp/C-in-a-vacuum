# MapFlags::from_raw

Function ID: MEM-a28 (domain MEM)

## Tier 1: Beginner

Rebuilds the seven modeled permission and structural flag bits (present, writable, user, accessed, dirty, no-execute, large-page) from raw entry bits. Any bit outside that set makes the conversion fail with a typed error instead of being ignored.

## Tier 2: Silicon Reality

O(1): one AND against the complement of the known-flag mask plus seven single-bit tests; constant-foldable. It is the only raw-to-flags constructor in the crate, so the fail-closed rejection of unknown bits (PWT, PCD, PAT-position, and bits 52..=62) is enforced at one gate for every decode path; the worst case is a single constant-time refusal. The large_page field is a decode-side marker for the PS bit and both mapping operations and protect refuse it in their arguments, because at the PT level bit 7 is PAT on real hardware and a caller-supplied large-page flag would encode a different mapping than intended.

## Silent Failure Checklist

1. Fallbacks: none; unknown bits never default to a permission.
2. Truncation: n/a; the field set is fixed at seven bits.
3. Wrapping: masks and bit tests only.
4. Error codes: ReservedFlags for any bit outside the known set.
