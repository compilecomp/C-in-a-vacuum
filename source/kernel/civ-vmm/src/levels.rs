// CEP:FILE: source/kernel/civ-vmm/src/levels.rs
// CEP:WHAT: The paging-mode value type (PageLevels: four or five table levels) with the CR4.LA57 detection constructors, the per-mode canonicality dispatch and typed error, the per-mode walk geometry (index shifts by depth, leaf-capable levels, index count), and the shift-based slot extraction every walk uses.
// CEP:WHY: ticket CEP-99 requires LA57 5-level paging scope: the fifth level (PML5 at bits 48..=56) changes which addresses are canonical, how deep every walk descends, and which levels can legally hold a PS leaf; concentrating the mode in one constructor-validated value keeps the 4-level and 5-level spaces from drifting apart (design.md 4.2, 4.5 no unauthorized mapping), and the CR4.LA57 hardware read itself is port scope (kernel-core), so the mode arrives as an explicit validated parameter rather than a register access this crate cannot perform.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: from_cr4 returns VmmError::InvalidArgument for a structurally impossible CR4 image (LA57 set with PAE clear, since 5-level paging requires the PAE long-mode translation); every other function is total and panic-free; no allocation, no I/O, no register access.
// CEP:ASSUMES: The CR4 image handed to from_cr4 was read by the caller (the port-scope boundary); bits 48..=56 of a linear address are the PML5 index only when the mode is Five; a Four space never reads the PML5 field, matching 4-level hardware that ignores those bits of a 48-bit canonical address.
// CEP:COST: O(1) per classification, slot extraction, or walk-geometry query; table lookups and masks only.
// CEP:EVIDENCE: unit tests in source/kernel/civ-vmm/tests/vmm_levels_tests.rs (LA57 boundary matrix MEM-c13, five-level walk matrix MEM-c14); Kani harness proof_la57_canonical_partition_exact.
// CEP:SECURITY: The mode is the authority on which canonicality rule applies (threat model TM-2): a 5-level space refuses 57-bit-noncanonical addresses with a typed error before any walk, and a 4-level space refuses the 48-bit-noncanonical class, so neither mode can index the hierarchy with an address the hardware would fault on.

//! The paging mode: 4-level (48-bit) or 5-level LA57 (57-bit).

use crate::addr::{
    is_canonical, is_canonical_57, PDPT_SHIFT, PD_SHIFT, PML4_SHIFT, PML5_SHIFT, PT_SHIFT,
};
use crate::error::VmmError;

/// Index levels of 4-level paging (PML4, PDPT, PD, PT).
// CEP:WHAT: Four-level index count constant.
// CEP:WHY: The walk depth is one named fact per mode, not a scattered literal.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 4-level paging.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm walk matrices.
const FOUR_LEVEL_COUNT: usize = 4;

/// Index levels of 5-level paging (PML5, PML4, PDPT, PD, PT).
// CEP:WHAT: Five-level index count constant.
// CEP:WHY: The walk depth of LA57 mode is one named fact (ticket CEP-99).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 5-level paging (CR4.LA57 set).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm five-level walk matrix (MEM-c14).
const FIVE_LEVEL_COUNT: usize = 5;

/// Bit position of CR4.LA57 (5-level paging enable).
// CEP:WHAT: CR4.LA57 bit position constant.
// CEP:WHY: Law 7: the architectural bit the mode is derived from is one named fact; the register read itself is port scope (kernel-core) and this crate only interprets the image the caller supplies.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 CR4 layout (Intel SDM volume 3, CR4 bit 12).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm CR4 detection matrix (MEM-c13).
pub const CR4_LA57_BIT: u32 = 12;

/// Bit position of CR4.PAE (physical address extension, required by long mode).
// CEP:WHAT: CR4.PAE bit position constant.
// CEP:WHY: 5-level paging exists only inside long mode, which requires PAE set, so a CR4 image with LA57 set and PAE clear is structurally impossible and from_cr4 refuses it fail-closed.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 CR4 layout (Intel SDM volume 3, CR4 bit 5).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm CR4 detection matrix (MEM-c13).
pub const CR4_PAE_BIT: u32 = 5;

/// Raw CR4.LA57 bit value.
const CR4_LA57_FLAG: u64 = 1u64 << CR4_LA57_BIT;

/// Raw CR4.PAE bit value.
const CR4_PAE_FLAG: u64 = 1u64 << CR4_PAE_BIT;

/// The shift of the table index each 4-level walk depth reads.
// CEP:WHAT: Four-level shift table constant.
// CEP:WHY: One array defines the 4-level walk geometry so the generic walk and the decomposition cannot disagree.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 4-level field positions.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm walk matrices.
const FOUR_LEVEL_SHIFTS: [u32; FOUR_LEVEL_COUNT] = [PML4_SHIFT, PDPT_SHIFT, PD_SHIFT, PT_SHIFT];

/// The shift of the table index each 5-level walk depth reads.
// CEP:WHAT: Five-level shift table constant.
// CEP:WHY: One array defines the LA57 walk geometry: PML5 sits above PML4, which keeps its 4-level position (ticket CEP-99).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: x86-64 5-level field positions.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm five-level walk matrix (MEM-c14).
const FIVE_LEVEL_SHIFTS: [u32; FIVE_LEVEL_COUNT] =
    [PML5_SHIFT, PML4_SHIFT, PDPT_SHIFT, PD_SHIFT, PT_SHIFT];

/// The number of index levels this crate's walks can read (the deepest mode).
// CEP:WHAT: Maximum index-level count constant.
// CEP:WHY: Fixed-size walk records (the parent chain) are sized by this bound, so no walk record can overflow for either mode.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Five is the deepest supported mode.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm walk matrices.
pub const MAX_INDEX_LEVELS: usize = FIVE_LEVEL_COUNT;

/// Walk depth of the page-directory level (the 2 MiB leaf level) counted
/// from the deepest level: index_count minus this value is the target depth
/// of every 2 MiB operation.
// CEP:WHAT: 2 MiB leaf-level depth-from-bottom constant.
// CEP:WHY: The 2 MiB map, unmap, split, and coalesce paths must name the same table level at both mode counts (the PD keeps its position when the fifth level is added above, ticket CEP-99), so the depth is one named mode-independent fact instead of a per-operation literal.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The PD is the second-deepest level in both modes.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm five-level walk matrix (MEM-c14); split and coalesce matrices (MEM-c16, MEM-c17).
pub(crate) const LARGE_LEAF_DEPTH_FROM_BOTTOM: usize = 2;

/// Walk depth of the PDPT level (the 1 GiB leaf level, ticket CEP-102)
/// counted from the deepest level: index_count minus this value is the
/// target depth of every 1 GiB operation.
// CEP:WHAT: 1 GiB leaf-level depth-from-bottom constant.
// CEP:WHY: The 1 GiB map, unmap, split, and coalesce paths must name the same table level at both mode counts (the PDPT keeps its position when the fifth level is added above, tickets CEP-99 and CEP-102), so the depth is one named mode-independent fact.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The PDPT is the third-deepest level in both modes.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm 1 GiB leaf matrix (MEM-c15); five-level walk matrix (MEM-c14).
pub(crate) const HUGE_LEAF_DEPTH_FROM_BOTTOM: usize = 3;

/// The paging mode of one address space.
///
/// `Four` is x86-64 4-level paging with 48-bit canonical addresses; `Five`
/// is LA57 5-level paging with 57-bit canonical addresses and a PML5 index
/// at bits 48..=56 of the linear address. The mode is fixed when the
/// address space is constructed ([`crate::space::AddressSpace::new_with_levels`])
/// and stands in for the CR4.LA57 detection: reading CR4 is port scope, so
/// the caller reads the register and passes the result (or the whole image)
/// to [`PageLevels::from_la57`] or [`PageLevels::from_cr4`].
// CEP:WHAT: The paging-mode value type.
// CEP:WHY: design.md 4.2 requires the address-space object to walk exactly as the hardware does for the mode the CPU is in; one closed value type is the single authority on walk depth, canonicality width, and leaf-capable levels, so the 4-level and 5-level paths share every walk (ticket CEP-99).
// CEP:STATUS: complete
// CEP:FAILURE: none as a value type; the constructors' failures are documented on each.
// CEP:ASSUMES: The mode cannot change during an address space's lifetime (CR4.LA57 toggling with live tables is a whole-machine restructure outside this model).
// CEP:COST: O(1) copy; no drop glue.
// CEP:EVIDENCE: cargo test -p civ-vmm five-level walk matrix (MEM-c14).
// CEP:SECURITY: The mode decides which non-canonical class is refused, so an address the current hardware would fault on never reaches a walk.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum PageLevels {
    /// 4-level paging, 48-bit canonical addresses (CR4.LA57 clear).
    Four,
    /// 5-level LA57 paging, 57-bit canonical addresses, PML5 at bits 48..=56.
    Five,
}

impl PageLevels {
    /// Builds the mode from the CR4.LA57 detection result.
    ///
    /// This is the explicit parameter that stands in for the CR4.LA57
    /// hardware read: the caller (kernel core, port scope) reads the
    /// register and reports the bit; the model never touches CR4 itself.
    // CEP:ID: MEM-a57
    // CEP:WHAT: Constructs the paging mode from the CR4.LA57 detection result.
    // CEP:WHY: ticket CEP-99 requires CR4.LA57 detection as the mode source; keeping the register read at the port boundary and taking the result as a validated parameter keeps this crate no_std, register-free, and testable, while the mode still decides canonicality and walk depth exactly as the hardware would.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over both detection results.
    // CEP:ASSUMES: The detection result is the bit value the caller read from CR4.LA57 (port scope, kernel-core).
    // CEP:COST: O(1) selection.
    // CEP:EVIDENCE: cargo test -p civ-vmm CR4 detection matrix (MEM-c13).
    // CEP:SECURITY: A wrong detection result selects the wrong canonicality rule, but both rules fail closed: each mode refuses its own non-canonical class with a typed error before any walk.
    pub const fn from_la57(la57_enabled: bool) -> Self {
        if la57_enabled {
            PageLevels::Five
        } else {
            PageLevels::Four
        }
    }

    /// Extracts the mode from a caller-read CR4 image.
    ///
    /// The image must be structurally consistent with long mode: LA57 set
    /// with PAE clear is impossible (5-level paging exists only inside the
    /// PAE-requiring long-mode translation) and is refused with
    /// [`VmmError::InvalidArgument`]. The raw register read is port scope;
    /// this function only interprets the image.
    // CEP:ID: MEM-a58
    // CEP:WHAT: Constructs the paging mode from a CR4 image, refusing the structurally impossible LA57-without-PAE combination.
    // CEP:WHY: ticket CEP-99 names CR4.LA57 detection; validating the image at the model boundary means a forged or truncated CR4 read cannot silently select 5-level walks over 4-level tables (design.md 4.5 fail closed on untrusted input; the port-scope read itself stays in kernel core).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns VmmError::InvalidArgument when LA57 is set and PAE is clear; Ok otherwise; total and panic-free over every u64 image.
    // CEP:ASSUMES: The image is the caller's CR4 read (untrusted input, threat model TM-2); other CR4 bits are not interpreted by this crate and pass through without effect.
    // CEP:COST: O(1): two bit tests.
    // CEP:EVIDENCE: cargo test -p civ-vmm CR4 detection matrix (MEM-c13).
    // CEP:SECURITY: The impossible combination is classified, not trusted; the mode cannot be forged from a contradictory register image.
    pub const fn from_cr4(cr4: u64) -> Result<Self, VmmError> {
        let la57 = (cr4 & CR4_LA57_FLAG) != 0;
        let pae = (cr4 & CR4_PAE_FLAG) != 0;
        if la57 && !pae {
            return Err(VmmError::InvalidArgument);
        }
        Ok(PageLevels::from_la57(la57))
    }

    /// Reports whether a virtual address is canonical for this mode.
    ///
    /// `Four` applies the 48-bit rule (bits 48..=63 equal bit 47); `Five`
    /// applies the 57-bit rule (bits 57..=63 equal bit 56). Every 48-bit
    /// canonical address is also 57-bit canonical; the difference class is
    /// the extra space the fifth level maps.
    // CEP:ID: MEM-a59
    // CEP:WHAT: The per-mode canonicality predicate dispatch.
    // CEP:WHY: One dispatch keeps the 4-level and 5-level refusals from drifting (standards 23.6.1 no duplicated checks) and gives walks a single classification step for the mode (ticket CEP-99; design.md 4.5 no unauthorized mapping).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over every u64 and both modes.
    // CEP:ASSUMES: The mode's rule is the hardware rule for the CR4.LA57 state the mode was built from.
    // CEP:COST: O(1): one shift and two comparisons after the dispatch.
    // CEP:EVIDENCE: cargo test -p civ-vmm LA57 boundary matrix (MEM-c13); Kani harness proof_la57_canonical_partition_exact.
    // CEP:SECURITY: Non-canonical addresses for the active mode never reach a walk.
    pub const fn is_canonical(&self, va: u64) -> bool {
        match self {
            PageLevels::Four => is_canonical(va),
            PageLevels::Five => is_canonical_57(va),
        }
    }

    /// The typed error for a non-canonical address in this mode.
    // CEP:WHAT: Per-mode canonicality error classification.
    // CEP:WHY: ticket CEP-99 requires per-mode typed errors, so a caller can tell a 48-bit refusal from a 57-bit refusal; one accessor keeps the classification identical everywhere the predicate is enforced.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over both modes.
    // CEP:ASSUMES: The caller has already observed is_canonical == false.
    // CEP:COST: O(1) selection.
    // CEP:EVIDENCE: cargo test -p civ-vmm LA57 boundary matrix (MEM-c13).
    pub(crate) const fn canonical_error(&self) -> VmmError {
        match self {
            PageLevels::Four => VmmError::NonCanonical,
            PageLevels::Five => VmmError::NonCanonical57,
        }
    }

    /// The number of index levels this mode walks (4 or 5).
    // CEP:ID: MEM-a60
    // CEP:WHAT: Per-mode walk-depth accessor.
    // CEP:WHY: Walks, tests, and proofs need the exact depth so accounting (fresh tables per walk) can be asserted; the accessor keeps the depth a property of the mode rather than a literal at each call site.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Fixed per mode.
    // CEP:COST: O(1) selection.
    // CEP:EVIDENCE: cargo test -p civ-vmm five-level walk matrix (MEM-c14).
    pub const fn index_count(&self) -> usize {
        match self {
            PageLevels::Four => FOUR_LEVEL_COUNT,
            PageLevels::Five => FIVE_LEVEL_COUNT,
        }
    }

    /// The shift of the table index slot at one walk depth.
    ///
    /// Depth 0 is the slot read from the root table (PML4 for `Four`,
    /// PML5 for `Five`); the deepest depth is the page-table slot (bits
    /// 12..=20). Depths beyond the mode's count clamp to the deepest shift
    /// (a defensive bound; no walk queries past its own target).
    // CEP:WHAT: Per-mode index-shift lookup.
    // CEP:WHY: The generic walk reads its slot indices through one lookup so the geometry cannot drift between map, unmap, protect, query, split, and coalesce (ticket CEP-99).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total for every depth (out-of-range depths clamp, and no walk queries them).
    // CEP:ASSUMES: Callers query depths below their target, which is at most index_count - 1.
    // CEP:COST: O(1) array index.
    // CEP:EVIDENCE: cargo test -p civ-vmm walk matrices (MEM-c14, MEM-c15).
    pub(crate) const fn shift_at(&self, depth: usize) -> u32 {
        match self {
            PageLevels::Four => {
                let clamped = if depth < FOUR_LEVEL_COUNT {
                    depth
                } else {
                    FOUR_LEVEL_COUNT - 1
                };
                FOUR_LEVEL_SHIFTS[clamped]
            }
            PageLevels::Five => {
                let clamped = if depth < FIVE_LEVEL_COUNT {
                    depth
                } else {
                    FIVE_LEVEL_COUNT - 1
                };
                FIVE_LEVEL_SHIFTS[clamped]
            }
        }
    }

    /// Reports whether a slot at one walk depth can legally hold a PS leaf.
    ///
    /// Only the PDPT level (1 GiB leaves, ticket CEP-102) and the PD level
    /// (2 MiB leaves) can; a PS bit at any other level is structurally
    /// impossible and classifies as [`VmmError::InvalidEntry`].
    // CEP:WHAT: Per-mode leaf-capable level predicate.
    // CEP:WHY: Walks must classify a large entry as a legitimate covering leaf at the PDPT or PD level but as a structural impossibility above them; one predicate keeps the classification identical across every walk at both level counts.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total for every depth.
    // CEP:ASSUMES: The slot's table level is identified by its index shift, which the mode fixes.
    // CEP:COST: O(1) shift comparison.
    // CEP:EVIDENCE: cargo test -p civ-vmm large-page and 1 GiB matrices (MEM-c05, MEM-c15).
    pub(crate) const fn leaf_capable(&self, depth: usize) -> bool {
        let shift = self.shift_at(depth);
        shift == PDPT_SHIFT || shift == PD_SHIFT
    }
}

/// Extracts the 9-bit table index at one shift from a virtual address.
// CEP:WHAT: Shift-based slot extraction.
// CEP:WHY: Every generic walk names slots through one extraction so indices are bounded by construction for any input, at any depth, in either mode.
// CEP:STATUS: complete
// CEP:FAILURE: none; total for every u64 and shift below 64.
// CEP:ASSUMES: The shift names a 9-bit index field of the x86-64 decomposition.
// CEP:COST: O(1): one shift and one mask.
// CEP:EVIDENCE: cargo test -p civ-vmm walk matrices.
pub(crate) fn slot_at(va: u64, shift: u32) -> u16 {
    ((va >> shift) & crate::addr::INDEX_MASK) as u16
}
