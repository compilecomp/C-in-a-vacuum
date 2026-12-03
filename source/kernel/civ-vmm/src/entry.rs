// CEP:FILE: source/kernel/civ-vmm/src/entry.rs
// CEP:WHAT: The x86-64 page-table entry codec: named bit positions (PRESENT 0, WRITABLE 1, USER 2, ACCESSED 5, DIRTY 6, PS 7, NX 63), the 12..=51 address window, the derived masks, the total encode/decode pair over the crate's flag structure, and the 1 GiB leaf encoder that sets the PS bit for the PDPT (level three) placement.
// CEP:WHY: design.md 4.2 requires the page mapper, unmapper, and permission manager to share one entry encoding; concentrating the bit layout here makes every entry this crate writes decodable by construction (design.md 4.5 no invalid page-table entry) and keeps the encoding the MMU consumes on real hardware defined in exactly one place, so model and hardware cannot drift apart silently; the 1 GiB class (ticket CEP-102) reuses the same PS bit at a different table level, so its minting lives beside the codec it extends.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: encode returns VmmError::InvalidAddress for an address with bits outside the 12..=51 window (which includes 4 KiB misalignment and beyond-52-bit overflow) and VmmError::InvalidFlags for a refused flag combination; decode returns VmmError::ReservedFlags for flag bits outside the known set; both are total and panic-free over every u64 input; no allocation, no I/O.
// CEP:ASSUMES: x86-64 paging at either level count (ticket CEP-99; the entry layout is mode-independent) with EFER.NXE enabled so bit 63 is NX rather than reserved; the model's known flag set is exactly the seven named bits, so real-hardware bits the model does not govern (PWT 3, PCD 4, PAT-position bits 8 through 11, and bits 52 through 62) are refused fail-closed on decode rather than silently ignored.
// CEP:COST: O(1) per encode or decode: one mask, one validate, one OR for encode; one mask, one from_raw for decode; constant fold on hot paths.
// CEP:EVIDENCE: unit tests in source/kernel/civ-vmm/tests/vmm_tests.rs (codec matrix MEM-c01); Kani proof proof_entry_codec_roundtrip.
// CEP:SECURITY: Entries are the control data every memory access flows through (design.md 4.5, threat model TM-2); decode refusing unknown bits means a corrupted or forged entry stops the walk instead of granting an unintended mapping.

//! Page-table entry codec for x86-64 paging (the layout is mode-independent).

use crate::addr::INDEX_BITS;
use crate::error::VmmError;
use crate::flags::MapFlags;

/// Bit position of the PRESENT flag.
// CEP:WHAT: PRESENT bit position constant.
// CEP:WHY: Law 7 bans scattered magic bits; the encoding is defined once here.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 4-level paging entry layout (design.md 1.3 supported page sizes).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm codec matrix.
pub const PRESENT_BIT: u32 = 0;
/// Bit position of the WRITABLE flag.
// CEP:WHAT: WRITABLE bit position constant.
// CEP:WHY: Law 7: one named definition for the write-permission bit.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 entry layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm codec matrix.
pub const WRITABLE_BIT: u32 = 1;
/// Bit position of the USER flag.
// CEP:WHAT: USER bit position constant.
// CEP:WHY: Law 7: one named definition for the user/supervisor bit.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 entry layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm codec matrix.
pub const USER_BIT: u32 = 2;
/// Bit position of the ACCESSED flag.
// CEP:WHAT: ACCESSED bit position constant.
// CEP:WHY: Law 7: one named definition for the accessed bit.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 entry layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm codec matrix.
pub const ACCESSED_BIT: u32 = 5;
/// Bit position of the DIRTY flag.
// CEP:WHAT: DIRTY bit position constant.
// CEP:WHY: Law 7: one named definition for the dirty bit.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 entry layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm codec matrix.
pub const DIRTY_BIT: u32 = 6;
/// Bit position of the PS flag (page size; PAT position at PT level).
// CEP:WHAT: PS bit position constant.
// CEP:WHY: Law 7: one named definition for the page-size bit that marks 2 MiB leaves at the PD level and 1 GiB leaves at the PDPT (level three) level (ticket CEP-102).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 entry layout; bit 7 at the PT level is PAT and is never set by this crate.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm large-page matrix; 1 GiB leaf matrix (MEM-c15).
pub const PS_BIT: u32 = 7;
/// Bit position of the NX (no-execute) flag.
// CEP:WHAT: NX bit position constant.
// CEP:WHY: Law 7: one named definition for the execute-disable bit.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: EFER.NXE is enabled (crate assumption); with NXE off bit 63 is reserved on real hardware.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm codec matrix.
pub const NX_BIT: u32 = 63;

/// Shift of the physical address field (4 KiB page frame base).
// CEP:WHAT: Address-field shift constant.
// CEP:WHY: The 4 KiB frame alignment and the address field position are one fact; a single constant keeps them from drifting.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: 4 KiB base page size (design.md 1.3).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm codec matrix.
pub const ADDRESS_SHIFT: u32 = 12;
/// Number of physical address bits carried by an entry (bits 12..=51).
// CEP:WHAT: Address-field width constant.
// CEP:WHY: The 52-bit physical-address ceiling of the model is this width plus the shift; one constant names it.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: 52-bit physical addresses (design.md 1.3 physical address width baseline).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm codec matrix.
pub const ADDRESS_BITS: u32 = 40;

/// Mask selecting the physical address field (bits 12..=51).
// CEP:WHAT: Address-field mask constant.
// CEP:WHY: Encode and decode and every walk share one mask so the address window cannot drift between them.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: ADDRESS_SHIFT and ADDRESS_BITS define the window.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm codec matrix; Kani proof proof_entry_codec_roundtrip.
pub const ADDRESS_MASK: u64 = ((1u64 << ADDRESS_BITS) - 1) << ADDRESS_SHIFT;

/// Mask selecting every flag bit the model knows (bits 0, 1, 2, 5, 6, 7, 63).
// CEP:WHAT: Known flag mask constant.
// CEP:WHY: decode refuses entries carrying bits outside this mask fail-closed, so unknown bits cannot pass as permissions.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The seven named bits are the model's complete flag set.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm codec matrix; Kani proof proof_entry_codec_roundtrip.
pub const FLAG_MASK: u64 = (1u64 << PRESENT_BIT)
    | (1u64 << WRITABLE_BIT)
    | (1u64 << USER_BIT)
    | (1u64 << ACCESSED_BIT)
    | (1u64 << DIRTY_BIT)
    | (1u64 << PS_BIT)
    | (1u64 << NX_BIT);

/// The present flag as a raw u64 bit.
// CEP:WHAT: PRESENT raw bit constant.
// CEP:WHY: Slot-occupancy and walk tests need the bit value without rederiving it.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: PRESENT_BIT.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm codec matrix.
pub const PRESENT_FLAG: u64 = 1u64 << PRESENT_BIT;

/// Number of entries in one page table.
// CEP:WHAT: Table size constant.
// CEP:WHY: 9-bit indices select among 512 entries; naming the size keeps the arena's table geometry and the index width in agreement.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 4-level paging.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm arena matrix.
pub const ENTRIES_PER_TABLE: usize = 1usize << INDEX_BITS;

/// Byte size of one page-table frame (the table's physical footprint).
// CEP:WHAT: Table frame size constant.
// CEP:WHY: The arena models each table as one 4 KiB physical frame so intermediate entries are real, hardware-walkable frame addresses; one constant names the footprint.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: 4 KiB base pages; the arena backing is byte-addressable memory in the model.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm arena matrix.
pub const TABLE_FRAME_BYTES: u64 = 1u64 << ADDRESS_SHIFT;

/// The empty (absent) slot encoding.
// CEP:WHAT: Absent-entry constant.
// CEP:WHY: Slot occupancy is defined as a nonzero raw value; one named constant keeps the zero encoding meaningful at every use site.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: A zero u64 names no mapping on real hardware.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm occupancy tests.
pub const EMPTY_ENTRY: u64 = 0;

/// Encodes a 4 KiB-aligned physical address and a flag set into one entry.
///
/// The address must be zero outside the 12..=51 bit window; the mask
/// therefore validates 4 KiB alignment and 52-bit representability in one
/// check, and a violation is returned as [`VmmError::InvalidAddress`]
/// rather than truncated. The flag set must pass
/// [`MapFlags::validate`]. The result is the exact u64 a hardware walker
/// consumes for the same mapping.
// CEP:ID: MEM-a26
// CEP:WHAT: Encodes a validated physical address and flag set into one page-table entry.
// CEP:WHY: design.md 4.2 page mapper and permission manager need one total encoder; validating alignment and representability here makes every entry this crate writes decodable by construction (design.md 4.5 no invalid page-table entry) and refuses silent truncation of out-of-window addresses (standards 66.2).
// CEP:STATUS: complete
// CEP:FAILURE: Returns VmmError::InvalidAddress when addr carries bits outside ADDRESS_MASK (covers 4 KiB misalignment and beyond-52-bit addresses), and VmmError::InvalidFlags for a refused flag combination; both are total over every u64 address and every flag value.
// CEP:ASSUMES: The caller-supplied address is untrusted (threat model TM-2); the flag structure's known set is total.
// CEP:COST: O(1): one AND, one validate, one OR, one shift-free assembly.
// CEP:OPTIMAL: lower-bound optimal
// CEP:OPTPROOF: encoding one address and one flag set into one u64 requires at least reading both and writing one word; the implementation performs exactly one mask test, one validation, and one OR. Benchmark receipt pending the CIV-4 hardware contract (ticket CEP-91).
// CEP:EVIDENCE: cargo test -p civ-vmm codec matrix (MEM-c01); Kani proof proof_entry_codec_roundtrip.
// CEP:SECURITY: Refusing out-of-window addresses prevents an overflowed or truncated frame number from aliasing arbitrary memory (design.md 4.5 no unauthorized mapping).
pub fn encode(addr: u64, flags: MapFlags) -> Result<u64, VmmError> {
    if (addr & !ADDRESS_MASK) != 0 {
        return Err(VmmError::InvalidAddress);
    }
    flags.validate()?;
    let entry = (addr & ADDRESS_MASK) | flags.to_raw();
    Ok(entry)
}

/// Decodes one entry into its physical address and flag set.
///
/// The returned address is the entry's 12..=51 field, so it is always
/// 4 KiB-aligned by construction of the mask. Flag bits outside the known
/// set are refused fail-closed with [`VmmError::ReservedFlags`]. Decode is
/// total and panic-free over every u64: it accepts any encoding within the
/// known bit set (including flag combinations the crate refuses to mint,
/// such as not-present-but-writable transition entries, because firmware or
/// a debugger can hand the kernel such entries), while
/// [`crate::entry::encode`] refuses to mint the combinations the model
/// declares unproducible; the asymmetry is exact and documented.
// CEP:ID: MEM-a27
// CEP:WHAT: Decodes one page-table entry into its address field and flag set, refusing unknown bits fail-closed.
// CEP:WHY: Every walk in design.md 4.2 (map, unmap, protect, query) consumes entries through one decoder so an entry with bits outside the known set stops the walk with a typed error instead of being interpreted as permissions the model never granted (design.md 4.5 no invalid page-table entry).
// CEP:STATUS: complete
// CEP:FAILURE: Returns VmmError::ReservedFlags when the entry carries flag bits outside FLAG_MASK; total and panic-free for every u64 otherwise.
// CEP:ASSUMES: The entry is untrusted (corruption or forgery, threat model TM-2); the known flag set is FLAG_MASK.
// CEP:COST: O(1): two masks and one from_raw.
// CEP:OPTIMAL: lower-bound optimal
// CEP:OPTPROOF: extracting one address field and one flag set from one u64 requires at least two masks; the implementation performs exactly that plus the unknown-bit rejection test. Benchmark receipt pending the CIV-4 hardware contract (ticket CEP-91).
// CEP:EVIDENCE: cargo test -p civ-vmm codec matrix (MEM-c01); Kani proof proof_entry_codec_roundtrip.
// CEP:SECURITY: Unknown-bit rejection means a forged entry cannot smuggle permissions the model does not define.
pub fn decode(entry: u64) -> Result<(u64, MapFlags), VmmError> {
    let flags = MapFlags::from_raw(entry & !ADDRESS_MASK)?;
    let addr = entry & ADDRESS_MASK;
    Ok((addr, flags))
}

/// Encodes one 1 GiB leaf entry (the PS bit set for the PDPT level).
///
/// The address must be 1 GiB-aligned and inside the encodable 12..=51
/// window; a violation is [`VmmError::InvalidAddress`], never a truncation
/// of the misaligned bits. The flag set must pass
/// [`MapFlags::validate`] with `large_page` clear: the operation itself
/// sets the PS bit (the granularity is structural, chosen by the
/// operation), exactly as the 2 MiB path does. The result is the entry a
/// hardware walker consumes for a 1 GiB leaf at the PDPT slot (level
/// three, ticket CEP-102).
// CEP:ID: MEM-a63
// CEP:WHAT: Encodes a validated 1 GiB-aligned physical address and flag set into one PS-set PDPT leaf entry.
// CEP:WHY: ticket CEP-102 requires PS-bit-at-level-three encoding; minting it through the shared codec (one alignment gate, one flag gate, one OR) keeps every 1 GiB leaf decodable by construction (design.md 4.5 no invalid page-table entry) and refuses silent truncation of misaligned or beyond-52-bit frames (standards 66.2).
// CEP:STATUS: complete
// CEP:FAILURE: Returns VmmError::InvalidAddress when pa is not 1 GiB-aligned or carries bits outside ADDRESS_MASK, and VmmError::InvalidFlags for a refused combination (including a caller-supplied large_page argument); both are total over every u64 and flag value; nothing is minted on any error path.
// CEP:ASSUMES: The caller-supplied address is untrusted (threat model TM-2); the 1 GiB alignment class is crate::addr::HUGE_PAGE_OFFSET_MASK.
// CEP:COST: O(1): one AND, one validate, one OR.
// CEP:OPTIMAL: lower-bound optimal
// CEP:OPTPROOF: encoding one address and one flag set into one u64 requires at least reading both and writing one word; the implementation performs exactly one alignment test, one mask test, one validation, and one OR. Benchmark receipt pending the CIV-4 hardware contract (ticket CEP-91).
// CEP:EVIDENCE: cargo test -p civ-vmm 1 GiB leaf matrix (MEM-c15).
// CEP:SECURITY: Refusing misaligned or out-of-window frames prevents an overflowed or truncated frame number from aliasing arbitrary memory at 1 GiB granularity (design.md 4.5 no unauthorized mapping).
pub fn encode_1g_leaf(pa: u64, flags: MapFlags) -> Result<u64, VmmError> {
    if (pa & crate::addr::HUGE_PAGE_OFFSET_MASK) != 0 {
        return Err(VmmError::InvalidAddress);
    }
    if flags.large_page {
        return Err(VmmError::InvalidFlags);
    }
    let mut leaf_flags = flags;
    leaf_flags.large_page = true;
    encode(pa, leaf_flags)
}
