// CEP:FILE: source/kernel/civ-vmm/src/addr.rs
// CEP:WHAT: Canonical-address validation and virtual-address decomposition for x86-64 48-bit addressing: the canonical predicate over bits 47..=63, the four 9-bit table-index fields plus the 12-bit page offset, and the derived alignment masks.
// CEP:WHY: design.md 4.2 requires every mapping operation to validate its virtual address before walking; one total predicate and one total decomposition keep the va contract (canonicality, alignment, index ranges) defined in a single place so no walk can reinterpret an address differently (design.md 4.5 no unauthorized mapping).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Both the predicate and the decomposition are total and panic-free over every u64; neither can fail; the predicate classifies, the decomposition masks.
// CEP:ASSUMES: 48-bit canonical addressing (bits 48..=63 must all equal bit 47; LA57 5-level paging with 57-bit canonicality is out of scope, ticket CEP-99); decomposition is defined for any u64 including non-canonical ones, because canonicality is a separate predicate the caller applies.
// CEP:COST: O(1) per predicate or decomposition: shifts and masks only, constant fold.
// CEP:EVIDENCE: unit tests in source/kernel/civ-vmm/tests/vmm_tests.rs (address matrix MEM-c02); Kani proof proof_canonical_classification_total.
// CEP:SECURITY: Untrusted virtual addresses (threat model TM-2) are classified before any walk; a non-canonical address can never index the hierarchy.

//! Canonical addresses and virtual-address decomposition.

/// Bit index of the canonical sign bit (bits 48..=63 replicate it).
// CEP:WHAT: Canonical sign bit index constant.
// CEP:WHY: Law 7: the 48-bit canonicality rule is one named fact.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: 48-bit canonical addressing (LA57 off, ticket CEP-99).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm address matrix.
pub const SIGN_BIT: u32 = 47;

/// Bit index where the sign-extension region begins.
// CEP:WHAT: Sign-region start index constant.
// CEP:WHY: The canonicality check reads bits 48..=63; naming the boundary keeps the rule mechanical.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: SIGN_BIT plus this boundary defines the replicated region.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm address matrix.
pub const HIGH_BIT: u32 = 48;

/// All-ones tail of the sign-extension region (17 ones from bit 47 up).
// CEP:WHAT: Sign-extended tail mask constant.
// CEP:WHY: A canonical address's bits 47..=63 are either all zeros or all ones; comparing the shifted tail against this mask decides it in one test.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: u64 shifts are well-defined for shift counts below 64.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm address matrix; Kani proof proof_canonical_classification_total.
pub const SIGN_TAIL_MASK: u64 = u64::MAX >> SIGN_BIT;

/// Shift of the PML4 index field (bits 39..=47).
// CEP:WHAT: PML4 index shift constant.
// CEP:WHY: The four-level walk positions are named once so the decomposition and any recomposition agree.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 4-level paging.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm address matrix.
pub const PML4_SHIFT: u32 = 39;
/// Shift of the PDPT index field (bits 30..=38).
// CEP:WHAT: PDPT index shift constant.
// CEP:WHY: Named level position for the walk.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 4-level paging.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm address matrix.
pub const PDPT_SHIFT: u32 = 30;
/// Shift of the PD index field (bits 21..=29).
// CEP:WHAT: PD index shift constant.
// CEP:WHY: Named level position for the walk.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 4-level paging.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm address matrix.
pub const PD_SHIFT: u32 = 21;
/// Shift of the PT index field (bits 12..=20).
// CEP:WHAT: PT index shift constant.
// CEP:WHY: Named level position for the walk.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 4-level paging.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm address matrix.
pub const PT_SHIFT: u32 = 12;

/// Width of one table index field.
// CEP:WHAT: Index field width constant.
// CEP:WHY: 9-bit indices make 512-entry tables; naming the width keeps index masks and the arena's table size in agreement.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 4-level paging.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm address matrix.
pub const INDEX_BITS: u32 = 9;

/// Mask selecting one 9-bit table index.
// CEP:WHAT: Index mask constant.
// CEP:WHY: The decomposition masks each index with this value so every extracted index is in 0..=511 by construction.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: INDEX_BITS.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm address matrix; Kani proof proof_canonical_classification_total.
pub const INDEX_MASK: u64 = (1u64 << INDEX_BITS) - 1;

/// Mask selecting the 4 KiB page offset (bits 0..=11).
// CEP:WHAT: Page offset mask constant.
// CEP:WHY: Alignment validation for 4 KiB operations tests exactly these bits.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: 4 KiB base pages.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm alignment matrix.
pub const OFFSET_MASK: u64 = (1u64 << PT_SHIFT) - 1;

/// Shift of the 2 MiB large-page boundary.
// CEP:WHAT: Large-page boundary shift constant.
// CEP:WHY: 2 MiB leaves align addresses at bit 21; naming the boundary keeps the large-page checks exact.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 2 MiB pages (PS bit at the PD level).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm large-page matrix.
pub const LARGE_PAGE_SHIFT: u32 = 21;

/// Mask selecting the 2 MiB page offset (bits 0..=20).
// CEP:WHAT: Large-page offset mask constant.
// CEP:WHY: Alignment validation for 2 MiB operations tests exactly these bits.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 2 MiB pages.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm large-page matrix.
pub const LARGE_PAGE_OFFSET_MASK: u64 = (1u64 << LARGE_PAGE_SHIFT) - 1;

/// Reports whether a virtual address is canonical.
///
/// An address is canonical when bits 48 through 63 all equal bit 47. The
/// predicate is total and panic-free over every u64; non-canonical
/// addresses are simply classified as `false`.
// CEP:ID: MEM-a29
// CEP:WHAT: The canonical-address predicate: bits 48..=63 must all equal bit 47.
// CEP:WHY: design.md 4.2 mapping operations must refuse non-canonical addresses before any walk, because a hardware walker fed such an address raises a fault rather than translating it (design.md 4.5 no unauthorized mapping); one total predicate classifies every u64 so no operation needs its own ad-hoc check.
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate over every u64, panic-free.
// CEP:ASSUMES: 48-bit canonical addressing; LA57 (57-bit canonical) is out of scope, ticket CEP-99.
// CEP:COST: O(1): one shift and two comparisons.
// CEP:OPTIMAL: lower-bound optimal
// CEP:OPTPROOF: deciding whether 17 bits are all zeros or all ones requires reading them; the shift and the two comparisons read exactly those bits once. Benchmark receipt pending the CIV-4 hardware contract (ticket CEP-91).
// CEP:EVIDENCE: cargo test -p civ-vmm address matrix (MEM-c02); Kani proof proof_canonical_classification_total.
// CEP:SECURITY: Non-canonical addresses never reach a walk, so bits 48..=63 can never leak into table indices.
pub const fn is_canonical(va: u64) -> bool {
    let tail = va >> SIGN_BIT;
    tail == 0 || tail == SIGN_TAIL_MASK
}

/// The decomposition of one virtual address into walk coordinates.
///
/// Four 9-bit table indices (PML4, PDPT, PD, PT) and the 12-bit page
/// offset. Every field is masked, so every index is in 0..=511 for any
/// u64 input.
// CEP:WHAT: The virtual-address decomposition value type.
// CEP:WHY: The four-level walk of design.md 4.2 needs one decomposition shared by map, unmap, protect, and query so two operations can never disagree about which slot an address names.
// CEP:STATUS: complete
// CEP:FAILURE: none as a value type; construction is total.
// CEP:ASSUMES: x86-64 4-level field positions as named above.
// CEP:COST: O(1) copy; no drop glue.
// CEP:EVIDENCE: cargo test -p civ-vmm address matrix (MEM-c02).
// CEP:SECURITY: Indices are bounded by construction, so an untrusted address cannot index outside a table.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct VaIndex {
    /// PML4 index (bits 39..=47).
    pub pml4: u16,
    /// PDPT index (bits 30..=38).
    pub pdpt: u16,
    /// PD index (bits 21..=29).
    pub pd: u16,
    /// PT index (bits 12..=20).
    pub pt: u16,
    /// Page offset (bits 0..=11).
    pub offset: u16,
}

impl VaIndex {
    /// Decomposes any u64 into its walk coordinates.
    ///
    /// Total and panic-free for every u64, including non-canonical
    /// addresses: canonicality is a separate predicate
    /// ([`is_canonical`]) the caller applies; decomposition only masks.
    // CEP:ID: MEM-a30
    // CEP:WHAT: Decomposes any u64 virtual address into the four 9-bit table indices and the 12-bit offset.
    // CEP:WHY: One total decomposition feeds every walk so the mapping, unmapping, permission, and query paths name the same slot for the same address (standards 23.6.1 no duplicated checks); masking keeps every index in range for any input.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total and panic-free over every u64.
    // CEP:ASSUMES: x86-64 field positions; non-canonical inputs decompose by masking.
    // CEP:COST: O(1): four shifts, four masks, one offset mask.
    // CEP:OPTIMAL: lower-bound optimal
    // CEP:OPTPROOF: extracting five fields requires at least five masks; the implementation performs exactly the five masks plus the shifts that position them. Benchmark receipt pending the CIV-4 hardware contract (ticket CEP-91).
    // CEP:EVIDENCE: cargo test -p civ-vmm address matrix (MEM-c02); Kani proof proof_canonical_classification_total.
    // CEP:SECURITY: Bounded indices for untrusted addresses (threat model TM-2).
    pub const fn from_va(va: u64) -> Self {
        Self {
            pml4: ((va >> PML4_SHIFT) & INDEX_MASK) as u16,
            pdpt: ((va >> PDPT_SHIFT) & INDEX_MASK) as u16,
            pd: ((va >> PD_SHIFT) & INDEX_MASK) as u16,
            pt: ((va >> PT_SHIFT) & INDEX_MASK) as u16,
            offset: (va & OFFSET_MASK) as u16,
        }
    }

    /// Recombines the coordinates into the 48-bit address they name.
    ///
    /// The inverse of [`VaIndex::from_va`] over the low 48 bits: the
    /// result has bits 48..=63 clear. Total for every decomposition value.
    // CEP:WHAT: Recombines the decomposition into the 48-bit address.
    // CEP:WHY: Round-trip proofs and tests need the inverse of the decomposition to pin that no bits are lost.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Field positions as named above.
    // CEP:COST: O(1): four shifts and four ORs.
    // CEP:EVIDENCE: cargo test -p civ-vmm address matrix (MEM-c02); Kani proof proof_canonical_classification_total.
    // CEP:SECURITY: Produces a bounded canonical-form address; no new reachability.
    pub const fn to_va(self) -> u64 {
        ((self.pml4 as u64) << PML4_SHIFT)
            | ((self.pdpt as u64) << PDPT_SHIFT)
            | ((self.pd as u64) << PD_SHIFT)
            | ((self.pt as u64) << PT_SHIFT)
            | (self.offset as u64)
    }
}
