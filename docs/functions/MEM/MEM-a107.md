# slot_type_tag

Function ID: MEM-a107 (domain MEM)

## Tier 1: Beginner

Generates one type's 64-bit FNV-1a digest over its type name (ticket CEP-105): the typed slot's stamping authority; distinct types collide only with probability about two to the minus 64, and an override colliding with the null marker is refused at construction.

## Tier 2: Silicon Reality

const fn computed at compile time for concrete types; zero runtime cost. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the digest is deterministic.
2. Truncation: the digest is the full 64-bit fold.
3. Wrapping: the FNV-1a multiply wraps in the u64 domain by construction.
4. Error codes: none; the null-tag collision refusal is the construction's.
