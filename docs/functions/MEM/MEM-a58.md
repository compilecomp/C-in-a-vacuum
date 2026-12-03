# PageLevels::from_cr4

Function ID: MEM-a58 (domain MEM)

## Tier 1: Beginner

Reads the paging mode out of a caller-supplied CR4 register image. LA57 set with PAE clear is structurally impossible (5-level paging exists only inside the PAE-requiring long mode) and is refused with InvalidArgument instead of silently selecting a mode. Every other image selects 4-level or 5-level exactly as from_la57 would, and uninterpreted CR4 bits pass through without effect.

## Tier 2: Silicon Reality

O(1): two bit tests and one selection. No allocation, no memory access beyond the argument. The validation is the fail-closed gate for a forged or truncated register read: a contradictory image cannot select 5-level walks over 4-level tables. Other CR4 bits are deliberately not interpreted; the model owns only LA57 (bit 12) and PAE (bit 5). Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the impossible combination is classified, never defaulted.
2. Truncation: none; the image is a full u64 and only two named bits are read.
3. Wrapping: none; bit tests only.
4. Error codes: InvalidArgument exactly when LA57 is set and PAE is clear; Ok otherwise.
