// CEP:FILE: source/kernel/civ-vmm/src/addr.rs
// CEP:WHAT: Canonical-address validation and virtual-address decomposition for x86-64 addressing at both paging widths: the 48-bit and LA57 57-bit canonical predicates, the five 9-bit table-index fields (PML5, PML4, PDPT, PD, PT) plus the 12-bit page offset, and the derived alignment masks for the 4 KiB, 2 MiB, and 1 GiB page classes.
// CEP:WHY: design.md 4.2 requires every mapping operation to validate its virtual address before walking; one total predicate pair and one total decomposition keep the va contract (canonicality per paging mode, alignment, index ranges) defined in a single place so no walk can reinterpret an address differently (design.md 4.5 no unauthorized mapping).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Both predicates and the decomposition are total and panic-free over every u64; neither can fail; the predicates classify, the decomposition masks.
// CEP:ASSUMES: 4-level paging uses 48-bit canonicality (bits 48..=63 replicate bit 47) and LA57 5-level paging uses 57-bit canonicality (bits 57..=63 replicate bit 56); the PML5 index field (bits 48..=56) is meaningful only in 5-level walks, where a 4-level space never reads it; decomposition is defined for any u64 including non-canonical ones, because canonicality is a separate predicate the caller applies.
// CEP:COST: O(1) per predicate or decomposition: shifts and masks only, constant fold.
// CEP:EVIDENCE: unit tests in source/kernel/civ-vmm/tests/vmm_tests.rs (address matrix MEM-c02) and tests/vmm_levels_tests.rs (LA57 boundary matrix MEM-c13); Kani proof proof_canonical_classification_total.
// CEP:SECURITY: Untrusted virtual addresses (threat model TM-2) are classified before any walk; a non-canonical address can never index the hierarchy at either paging width.

//! Canonical addresses and virtual-address decomposition.

/// Bit index of the canonical sign bit (bits 48..=63 replicate it).
// CEP:WHAT: Canonical sign bit index constant.
// CEP:WHY: Law 7: the 48-bit canonicality rule is one named fact.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: 48-bit canonical addressing (LA57 off).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm address matrix.
pub const SIGN_BIT: u32 = 47;

/// Bit index where the 48-bit sign-extension region begins.
// CEP:WHAT: Sign-region start index constant.
// CEP:WHY: The canonicality check reads bits 48..=63; naming the boundary keeps the rule mechanical.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: SIGN_BIT plus this boundary defines the replicated region.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm address matrix.
pub const HIGH_BIT: u32 = 48;

/// All-ones tail of the 48-bit sign-extension region (17 ones from bit 47 up).
// CEP:WHAT: Sign-extended tail mask constant.
// CEP:WHY: A canonical address's bits 47..=63 are either all zeros or all ones; comparing the shifted tail against this mask decides it in one test.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: u64 shifts are well-defined for shift counts below 64.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm address matrix; Kani proof proof_canonical_classification_total.
pub const SIGN_TAIL_MASK: u64 = u64::MAX >> SIGN_BIT;

/// Bit index of the LA57 canonical sign bit (bits 57..=63 replicate it).
// CEP:WHAT: LA57 sign bit index constant.
// CEP:WHY: Law 7: the 57-bit canonicality rule of 5-level paging is one named fact (ticket CEP-99).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: LA57 5-level paging (CR4.LA57 set).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm LA57 boundary matrix (MEM-c13).
pub const LA57_SIGN_BIT: u32 = 56;

/// Bit index where the LA57 sign-extension region begins.
// CEP:WHAT: LA57 sign-region start index constant.
// CEP:WHY: The 57-bit canonicality check reads bits 57..=63; naming the boundary keeps the rule mechanical and distinct from the 48-bit boundary.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: LA57_SIGN_BIT plus this boundary defines the replicated region.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm LA57 boundary matrix (MEM-c13).
pub const LA57_HIGH_BIT: u32 = 57;

/// All-ones tail of the LA57 sign-extension region (8 ones from bit 56 up).
// CEP:WHAT: LA57 sign-extended tail mask constant.
// CEP:WHY: A 57-bit canonical address's bits 56..=63 are either all zeros or all ones; comparing the shifted tail against this mask decides it in one test, exactly as the 48-bit rule does one level down.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: u64 shifts are well-defined for shift counts below 64.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm LA57 boundary matrix (MEM-c13); Kani harness proof_la57_canonical_partition_exact.
pub const LA57_SIGN_TAIL_MASK: u64 = u64::MAX >> LA57_SIGN_BIT;

/// Shift of the PML5 index field (bits 48..=56), read only in 5-level walks.
// CEP:WHAT: PML5 index shift constant.
// CEP:WHY: The fifth-level walk position is named once so the decomposition and the walk agree (ticket CEP-99).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 5-level paging (CR4.LA57 set).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm five-level walk matrix (MEM-c14).
pub const PML5_SHIFT: u32 = 48;
/// Shift of the PML4 index field (bits 39..=47).
// CEP:WHAT: PML4 index shift constant.
// CEP:WHY: The walk positions are named once so the decomposition and any recomposition agree; in 5-level mode PML4 keeps this position (ticket CEP-99).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 paging, both level counts.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm address matrix.
pub const PML4_SHIFT: u32 = 39;
/// Shift of the PDPT index field (bits 30..=38).
// CEP:WHAT: PDPT index shift constant.
// CEP:WHY: Named level position for the walk; also the boundary of the 1 GiB page class, because the PDPT entries a 1 GiB leaf replaces are indexed by these bits (ticket CEP-102).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 paging, both level counts.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm address matrix; 1 GiB leaf matrix (MEM-c15).
pub const PDPT_SHIFT: u32 = 30;
/// Shift of the PD index field (bits 21..=29).
// CEP:WHAT: PD index shift constant.
// CEP:WHY: Named level position for the walk.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 paging, both level counts.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm address matrix.
pub const PD_SHIFT: u32 = 21;
/// Shift of the PT index field (bits 12..=20).
// CEP:WHAT: PT index shift constant.
// CEP:WHY: Named level position for the walk.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 paging at both level counts (the PT position is mode-independent).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm address matrix.
pub const PT_SHIFT: u32 = 12;

/// Width of one table index field.
// CEP:WHAT: Index field width constant.
// CEP:WHY: 9-bit indices make 512-entry tables; naming the width keeps index masks and the arena's table size in agreement.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 paging at both level counts (the 9-bit index width is mode-independent).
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

/// Byte size of one 2 MiB frame (the large-page physical stride).
// CEP:WHAT: 2 MiB frame size constant.
// CEP:WHY: Splitting a 1 GiB leaf and coalescing 2 MiB leaves stride physical addresses by exactly one 2 MiB frame (ticket CEP-100); naming the stride keeps the arithmetic and the alignment class in agreement.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 2 MiB pages.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm split and coalesce matrices (MEM-c16, MEM-c17).
pub const LARGE_FRAME_BYTES: u64 = 1u64 << LARGE_PAGE_SHIFT;

/// Shift of the 1 GiB huge-page boundary (the PDPT level; ticket CEP-102).
// CEP:WHAT: 1 GiB page-class boundary shift constant.
// CEP:WHY: 1 GiB leaves align addresses at bit 30 and occupy the PDPT slot a page-directory link otherwise would; naming the boundary keeps the 1 GiB checks exact and distinct from the 2 MiB class.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 1 GiB pages (PS bit set at the PDPT level).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm 1 GiB leaf matrix (MEM-c15).
pub const HUGE_PAGE_SHIFT: u32 = 30;

/// Mask selecting the 1 GiB page offset (bits 0..=29).
// CEP:WHAT: 1 GiB page offset mask constant.
// CEP:WHY: Alignment validation for 1 GiB operations tests exactly these bits (ticket CEP-102).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 1 GiB pages.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm 1 GiB leaf matrix (MEM-c15).
pub const HUGE_PAGE_OFFSET_MASK: u64 = (1u64 << HUGE_PAGE_SHIFT) - 1;

/// Byte size of one 1 GiB frame (the huge-page physical footprint).
// CEP:WHAT: 1 GiB frame size constant.
// CEP:WHY: The 1 GiB alignment class is one named fact: a 1 GiB leaf's physical address is a multiple of this value (ticket CEP-102).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 1 GiB pages.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm 1 GiB leaf matrix (MEM-c15).
pub const HUGE_FRAME_BYTES: u64 = 1u64 << HUGE_PAGE_SHIFT;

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
// CEP:ASSUMES: 48-bit canonical addressing; the 57-bit rule is [is_canonical_57] and the per-mode dispatch is [crate::levels::PageLevels::is_canonical].
// CEP:COST: O(1): one shift and two comparisons.
// CEP:OPTIMAL: lower-bound optimal
// CEP:OPTPROOF: deciding whether 17 bits are all zeros or all ones requires reading them; the shift and the two comparisons read exactly those bits once. Benchmark receipt pending the CIV-4 hardware contract (ticket CEP-91).
// CEP:EVIDENCE: cargo test -p civ-vmm address matrix (MEM-c02); Kani proof proof_canonical_classification_total.
// CEP:SECURITY: Non-canonical addresses never reach a walk, so bits 48..=63 can never leak into table indices.
pub const fn is_canonical(va: u64) -> bool {
    let tail = va >> SIGN_BIT;
    tail == 0 || tail == SIGN_TAIL_MASK
}

/// Reports whether a virtual address is 57-bit canonical (LA57).
///
/// An address is 57-bit canonical when bits 57 through 63 all equal bit 56.
/// This is the paging-width rule of 5-level paging (CR4.LA57 set); every
/// 48-bit canonical address is also 57-bit canonical, and the difference
/// class (57-bit canonical but not 48-bit canonical) is exactly the extra
/// address space the fifth level adds. The predicate is total and
/// panic-free over every u64.
// CEP:ID: MEM-a56
// CEP:WHAT: The LA57 canonical-address predicate: bits 57..=63 must all equal bit 56.
// CEP:WHY: A 5-level space of design.md 4.2 must refuse 57-bit-noncanonical addresses before any walk, exactly as the 48-bit rule does for 4-level spaces (ticket CEP-99; design.md 4.5 no unauthorized mapping); one total predicate classifies every u64 so the fifth-level walk never leaks non-canonical bits into the PML5 index.
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate over every u64, panic-free.
// CEP:ASSUMES: LA57 5-level paging; the 48-bit rule is is_canonical and neither predicate implies the converse direction except that 48-bit canonicality implies 57-bit canonicality.
// CEP:COST: O(1): one shift and two comparisons.
// CEP:OPTIMAL: lower-bound optimal
// CEP:OPTPROOF: deciding whether 8 bits are all zeros or all ones requires reading them; the shift and the two comparisons read exactly those bits once. Benchmark receipt pending the CIV-4 hardware contract (ticket CEP-91).
// CEP:EVIDENCE: cargo test -p civ-vmm LA57 boundary matrix (MEM-c13); Kani harness proof_la57_canonical_partition_exact.
// CEP:SECURITY: 57-bit-noncanonical addresses never reach a 5-level walk, so bits 57..=63 can never leak into the PML5 index.
pub const fn is_canonical_57(va: u64) -> bool {
    let tail = va >> LA57_SIGN_BIT;
    tail == 0 || tail == LA57_SIGN_TAIL_MASK
}

/// The decomposition of one virtual address into walk coordinates.
///
/// Five 9-bit table indices (PML5, PML4, PDPT, PD, PT) and the 12-bit page
/// offset. The PML5 field (bits 48..=56) is read only by 5-level walks; a
/// 4-level space never consults it. Every field is masked, so every index
/// is in 0..=511 for any u64 input.
// CEP:WHAT: The virtual-address decomposition value type.
// CEP:WHY: The walks of design.md 4.2 at either level count need one decomposition shared by map, unmap, protect, and query so two operations can never disagree about which slot an address names (ticket CEP-99).
// CEP:STATUS: complete
// CEP:FAILURE: none as a value type; construction is total.
// CEP:ASSUMES: x86-64 field positions at both level counts as named above.
// CEP:COST: O(1) copy; no drop glue.
// CEP:EVIDENCE: cargo test -p civ-vmm address matrix (MEM-c02); LA57 boundary matrix (MEM-c13).
// CEP:SECURITY: Indices are bounded by construction, so an untrusted address cannot index outside a table.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct VaIndex {
    /// PML5 index (bits 48..=56), read only in 5-level walks.
    pub pml5: u16,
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
    /// ([`is_canonical`] or [`is_canonical_57`]) the caller applies;
    /// decomposition only masks.
    // CEP:ID: MEM-a30
    // CEP:WHAT: Decomposes any u64 virtual address into the five 9-bit table indices (PML5 through PT) and the 12-bit offset.
    // CEP:WHY: One total decomposition feeds every walk at either level count so the mapping, unmapping, permission, and query paths name the same slot for the same address (standards 23.6.1 no duplicated checks); masking keeps every index in range for any input.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total and panic-free over every u64.
    // CEP:ASSUMES: x86-64 field positions at both level counts; non-canonical inputs decompose by masking.
    // CEP:COST: O(1): five shifts, five masks, one offset mask.
    // CEP:OPTIMAL: lower-bound optimal
    // CEP:OPTPROOF: extracting six fields requires at least six masks; the implementation performs exactly the six masks plus the shifts that position them. Benchmark receipt pending the CIV-4 PMC hardware contract (ticket CEP-91).
    // CEP:EVIDENCE: cargo test -p civ-vmm address matrix (MEM-c02); LA57 boundary matrix (MEM-c13); Kani proof proof_canonical_classification_total.
    // CEP:SECURITY: Bounded indices for untrusted addresses (threat model TM-2).
    pub const fn from_va(va: u64) -> Self {
        Self {
            pml5: ((va >> PML5_SHIFT) & INDEX_MASK) as u16,
            pml4: ((va >> PML4_SHIFT) & INDEX_MASK) as u16,
            pdpt: ((va >> PDPT_SHIFT) & INDEX_MASK) as u16,
            pd: ((va >> PD_SHIFT) & INDEX_MASK) as u16,
            pt: ((va >> PT_SHIFT) & INDEX_MASK) as u16,
            offset: (va & OFFSET_MASK) as u16,
        }
    }

    /// Recombines the coordinates into the low-57-bit address they name.
    ///
    /// The inverse of [`VaIndex::from_va`] over the low 57 bits: the result
    /// has bits 57..=63 clear and carries the PML5 index in bits 48..=56.
    /// A 4-level consumer sees bits 48..=56 only through the canonicality
    /// predicate, never through this recomposition. Total for every
    /// decomposition value.
    // CEP:ID: MEM-a68
    // CEP:WHAT: Recombines the decomposition into the 57-bit address.
    // CEP:WHY: Round-trip proofs and tests need the inverse of the decomposition to pin that no bits are lost at either paging width (ticket CEP-99).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Field positions at both level counts as named above.
    // CEP:COST: O(1): five shifts and five ORs.
    // CEP:EVIDENCE: cargo test -p civ-vmm address matrix (MEM-c02); LA57 boundary matrix (MEM-c13); Kani proof proof_canonical_classification_total.
    // CEP:SECURITY: Produces a bounded canonical-form address; no new reachability.
    pub const fn to_va(self) -> u64 {
        ((self.pml5 as u64) << PML5_SHIFT)
            | ((self.pml4 as u64) << PML4_SHIFT)
            | ((self.pdpt as u64) << PDPT_SHIFT)
            | ((self.pd as u64) << PD_SHIFT)
            | ((self.pt as u64) << PT_SHIFT)
            | (self.offset as u64)
    }
}
