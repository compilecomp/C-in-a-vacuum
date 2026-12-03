# test_typed_wrong_type_matrix

Function ID: MEM-c29 (domain MEM)

## Tier 1: Beginner

Adversarial wrong-type matrix (ticket CEP-105): a live slot stamped one type freed through another's destructor is refused with TypeMismatch and bit-identical slab and tag state, the slot stays live and frees correctly afterward, stale and forged handles classify by the slab taxonomy before the tag check, a multi-epoch slot carries its current epoch's stamp, and cross-instance handles fail through the wrong slab's validation.

## Tier 2: Silicon Reality

Host test target; offline; adversary-dominant distribution. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the refusal is transactional.
2. Truncation: the state witness covers the full tag store.
3. Wrapping: the epoch arithmetic is exact.
4. Error codes: TypeMismatch, StaleHandle, InvalidSlot with taxonomy-before-tag ordering.
