// CEP:FILE: source/kernel/civ-vmm/src/flags.rs
// CEP:WHAT: The mapping flag structure: the seven modeled permission and structural bits (present, writable, user, accessed, dirty, no-execute, large-page), the raw-bits conversions in both directions with unknown-bit rejection, the refused-combination predicate, and the fixed intermediate-entry flag set.
// CEP:WHY: design.md 4.2 requires a permission manager and design.md 4.5 requires permission correctness; one value type with a total raw-bits mapping and an explicit validation predicate makes the set of mintable entries exactly the set the model documents, and pins which combinations hardware would treat as reserved or unreachable.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: from_raw returns VmmError::ReservedFlags for bits outside the known set; validate returns VmmError::InvalidFlags for dirty-without-accessed; to_raw is total; no panic on any input; no allocation, no I/O.
// CEP:ASSUMES: EFER.NXE is enabled so no-execute is a permission; not-present entries with other bits set are legal encodings (hardware ignores the address and permission bits when PRESENT is 0), so validation refuses exactly one combination, dirty with accessed clear, because the MMU sets DIRTY only on writes to leaves whose ACCESSED it has already set and the state is unreachable by hardware; the large-page field is a decode-side structural marker for bit 7 and both mapping operations refuse it in their arguments (at the PT level bit 7 is PAT on real hardware, so a caller-supplied large-page flag would mint a different mapping than intended).
// CEP:COST: O(1) per conversion or validation; constant fold.
// CEP:EVIDENCE: unit tests in source/kernel/civ-vmm/tests/vmm_tests.rs (flag matrix MEM-c01, MEM-c02); Kani proof proof_entry_codec_roundtrip.
// CEP:SECURITY: The flag structure is the permission surface of every mapping (design.md 4.5 permission correctness, threat model TM-2); combinations the model cannot justify are refused at the single minting gate rather than reaching hardware.

//! Mapping flags for page-table entries.

use crate::entry::{ACCESSED_BIT, DIRTY_BIT, NX_BIT, PRESENT_BIT, PS_BIT, USER_BIT, WRITABLE_BIT};
use crate::error::VmmError;

/// The permission and structural flags of one mapping.
///
/// The `large_page` field is a decode-side marker for the PS bit: it is
/// `true` exactly for 2 MiB leaves read back from a page directory. Both
/// mapping operations and `protect` refuse it in their arguments because
/// the mapping granularity is structural, chosen by the operation, not a
/// permission.
// CEP:WHAT: The mapping flag value type.
// CEP:WHY: design.md 4.2 permission manager needs one value type shared by encode, decode, and protect so the permission surface is a single, documented set.
// CEP:STATUS: complete
// CEP:FAILURE: none as a plain value type; validation failures are reported by validate and from_raw.
// CEP:ASSUMES: The seven fields are the complete modeled flag set; the default is all-false.
// CEP:COST: O(1) copy (one u64-equivalent register set); no drop glue.
// CEP:EVIDENCE: cargo test -p civ-vmm flag matrix.
// CEP:SECURITY: Fields are plain values; every minting path validates through validate.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct MapFlags {
    /// Entry is present (hardware walks through or to it).
    pub present: bool,
    /// Entry permits writes (leaf) or write access through it (intermediate).
    pub writable: bool,
    /// Entry permits user-mode access.
    pub user: bool,
    /// ACCESSED bit: the MMU has touched this leaf (or a pre-set marker).
    pub accessed: bool,
    /// DIRTY bit: the MMU has written this leaf (or a pre-set marker).
    pub dirty: bool,
    /// No-execute bit (bit 63; requires EFER.NXE, a crate assumption).
    pub no_execute: bool,
    /// PS bit set in the entry (decode-side 2 MiB leaf marker).
    pub large_page: bool,
}

impl MapFlags {
    /// Decodes the flag bits of one entry, refusing unknown bits.
    ///
    /// Bits outside the known set make the whole decode fail closed with
    /// [`VmmError::ReservedFlags`]; the model never silently ignores an
    /// unknown bit even where real hardware would.
    // CEP:ID: MEM-a28
    // CEP:WHAT: Rebuilds the flag set from raw flag bits, rejecting every bit outside the known set.
    // CEP:WHY: The decode path of design.md 4.2 walks must refuse entries carrying bits the model does not govern (PWT, PCD, PAT-position, and 52..62), so a corrupted or forged entry cannot be interpreted as carrying permissions it does not (design.md 4.5 no invalid page-table entry; threat model TM-2).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns VmmError::ReservedFlags when raw carries bits outside FLAG_MASK; total and panic-free for every u64.
    // CEP:ASSUMES: The raw bits are untrusted; the known set is the seven modeled bits.
    // CEP:COST: O(1): one AND and seven bit tests.
    // CEP:EVIDENCE: cargo test -p civ-vmm codec matrix (MEM-c01); Kani proof proof_entry_codec_roundtrip.
    // CEP:SECURITY: Fail-closed unknown-bit rejection at the only raw-to-flags constructor.
    pub fn from_raw(raw: u64) -> Result<Self, VmmError> {
        if (raw & !FLAG_MASK_VALUE) != 0 {
            return Err(VmmError::ReservedFlags);
        }
        Ok(Self {
            present: raw & PRESENT_FLAG_VALUE != 0,
            writable: raw & WRITABLE_FLAG_VALUE != 0,
            user: raw & USER_FLAG_VALUE != 0,
            accessed: raw & ACCESSED_FLAG_VALUE != 0,
            dirty: raw & DIRTY_FLAG_VALUE != 0,
            no_execute: raw & NX_FLAG_VALUE != 0,
            large_page: raw & PS_FLAG_VALUE != 0,
        })
    }

    /// Encodes the flag set into its raw bits.
    ///
    /// Total for every combination; the produce-side gate is
    /// [`MapFlags::validate`], which `encode` applies before assembling an
    /// entry.
    // CEP:WHAT: Encodes the flag set into raw entry bits.
    // CEP:WHY: The encode path of design.md 4.2 needs the exact inverse of from_raw over the known set so round-trips are exact.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The seven modeled bits are the complete set.
    // CEP:COST: O(1); seven multiply-OR terms, constant fold.
    // CEP:EVIDENCE: cargo test -p civ-vmm codec matrix (MEM-c01); Kani proof proof_entry_codec_roundtrip.
    // CEP:SECURITY: Produces exactly the modeled bits; nothing else can appear in a minted entry.
    pub const fn to_raw(self) -> u64 {
        ((self.present as u64) * PRESENT_FLAG_VALUE)
            | ((self.writable as u64) * WRITABLE_FLAG_VALUE)
            | ((self.user as u64) * USER_FLAG_VALUE)
            | ((self.accessed as u64) * ACCESSED_FLAG_VALUE)
            | ((self.dirty as u64) * DIRTY_FLAG_VALUE)
            | ((self.no_execute as u64) * NX_FLAG_VALUE)
            | ((self.large_page as u64) * PS_FLAG_VALUE)
    }

    /// Validates the flag combination for minting.
    ///
    /// Exactly one combination is refused: `dirty` set with `accessed`
    /// clear. The MMU sets DIRTY only on a write to a leaf whose ACCESSED
    /// it has already set, so the state is unreachable by hardware, and the
    /// model refuses to encode it rather than mint an entry hardware could
    /// never produce. Not-present entries with any other bits set are legal
    /// encodings: hardware ignores address and permission bits when PRESENT
    /// is clear, so a not-present-but-writable transition entry is accepted
    /// by design.
    // CEP:WHAT: The refused-combination predicate for minted flag sets.
    // CEP:WHY: design.md 4.5 permission correctness and the standards 66.6 silent-default rule require the set of mintable combinations to be exactly the set the model can justify; documenting and enforcing the single refusal keeps the boundary mechanical.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns VmmError::InvalidFlags when dirty is set and accessed is clear; Ok otherwise; total.
    // CEP:ASSUMES: EFER.NXE enabled; not-present combinations are legal encodings (documented above).
    // CEP:COST: O(1): two bit tests.
    // CEP:EVIDENCE: cargo test -p civ-vmm flag matrix (MEM-c01, MEM-c02).
    // CEP:SECURITY: The only hardware-unreachable combination cannot be minted; everything refused is named here.
    pub fn validate(&self) -> Result<(), VmmError> {
        if self.dirty && !self.accessed {
            return Err(VmmError::InvalidFlags);
        }
        Ok(())
    }
}

/// The flag set written into every intermediate entry this crate creates.
///
/// Present, writable, and user are set so the leaf's own user and writable
/// bits govern user-mode and write reachability exactly as x86-64 requires
/// (user access needs USER set at every level; write access needs WRITABLE
/// at every level). NX is clear so the leaf's no-execute bit governs
/// execution.
// CEP:WHAT: The fixed intermediate-entry flag constant.
// CEP:WHY: Intermediate tables are structural, not policy; one constant keeps every level's link encoding identical and hardware-reachable.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition; it satisfies validate by construction.
// CEP:ASSUMES: x86-64 reachability semantics for USER and WRITABLE across levels.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm walk tests (MEM-c03, MEM-c04).
// CEP:SECURITY: Intermediates carry no policy of their own; the leaf is the single permission authority.
pub const INTERMEDIATE_TABLE_FLAGS: MapFlags = MapFlags {
    present: true,
    writable: true,
    user: true,
    accessed: false,
    dirty: false,
    no_execute: false,
    large_page: false,
};

// Local raw-bit constants derived from the named positions; module-private
// so the entry module stays the single public authority for the layout.
const PRESENT_FLAG_VALUE: u64 = 1u64 << PRESENT_BIT;
const WRITABLE_FLAG_VALUE: u64 = 1u64 << WRITABLE_BIT;
const USER_FLAG_VALUE: u64 = 1u64 << USER_BIT;
const ACCESSED_FLAG_VALUE: u64 = 1u64 << ACCESSED_BIT;
const DIRTY_FLAG_VALUE: u64 = 1u64 << DIRTY_BIT;
const NX_FLAG_VALUE: u64 = 1u64 << NX_BIT;
const PS_FLAG_VALUE: u64 = 1u64 << PS_BIT;
const FLAG_MASK_VALUE: u64 = PRESENT_FLAG_VALUE
    | WRITABLE_FLAG_VALUE
    | USER_FLAG_VALUE
    | ACCESSED_FLAG_VALUE
    | DIRTY_FLAG_VALUE
    | NX_FLAG_VALUE
    | PS_FLAG_VALUE;
