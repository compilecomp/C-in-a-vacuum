# civ-boot ElfHeader::parse

Function ID: CS-d01 (domain CS)

## Tier 1: Beginner

Checks the fixed 64-byte header every ELF64 kernel image starts with: the four magic bytes, the 64-bit class, the little-endian byte order, the executable type, the x86-64 machine, a nonzero entry address, a nonzero program-header count, and a program-header table that lies fully inside the image. Returns the entry, table offset, and count, or a named error saying exactly which check failed, in a fixed order from shortest input to deepest containment. No address in the header is trusted until this gate passes.

## Tier 2: Silicon Reality

O(1): one length compare, a four-byte magic scan, six identity compares, and one checked multiply-add for the table end compared against the slice length; every field read is a bounds-checked little-endian decode, so an overlong declared table can never drive an out-of-bounds read. Constant memory, no allocation, one rejection path per check.

## Silent Failure Checklist

1. Fallbacks: none; every rejection is a typed error and no default field value is ever returned.
2. Truncation: an image shorter than the fixed header fails closed as HeaderOutOfBounds before any field is read; a field read that would cross the image end maps to the same error.
3. Wrapping: the table-end computation uses checked u64 arithmetic; an overflowing table extent fails closed as PhdrOutOfBounds instead of wrapping into containment.
4. Error codes: HeaderOutOfBounds, BadMagic, BadClass, BadEndian, BadType, BadMachine, ZeroEntry, NoProgramHeaders, PhdrOutOfBounds, in that fixed order.
