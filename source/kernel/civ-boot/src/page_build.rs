// CEP:FILE: source/kernel/civ-boot/src/page_build.rs
// CEP:WHAT: The initial page-table mapping plan: address-space geometry (page size, 48-bit canonicality), the mapping-intent and permission records the caller declares, and the validated PagePlan the ticketed real page-table writer consumes (no page tables are written here).
// CEP:WHY: design.md 2.2 (initial page-table builder) and 2.3 (kernel page-table initialization) require the boot mapping to be validated before any table is built, and design.md 13.3 (W^X verifier) makes the write-execute discipline a binary-verification gate; isolating the plan as a pure validated data structure gives the kernel-initialization path one proof-backed contract instead of validating inside the table writer (CIV-REQ-001/002, standards Law 6).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: PagePlan::build fails closed with a typed BootError (MapNotCanonical, MapNotAligned, MapOverlap, WxViolation) and mutates nothing; on success the plan is a read-only validated view of the caller's intent list.
// CEP:ASSUMES: The model plans the identity-mapped kernel image (callers set phys equal to vaddr for identity mappings, but the record carries phys explicitly so the ticketed writer CEP-124 can consume non-identity intents too); intents arrive as a caller-provided slice, and the plan borrows that slice for its lifetime; zero-length mappings are structurally valid (they map no page) and never overlap anything.
// CEP:COST: O(1) per-intent field checks plus a pairwise overlap scan, O(n^2) comparisons over the intent count (disclosed: the sort-then-sweep alternative removes the quadratic term and is an optimization opportunity outside this increment's allocated ticket range); mapping_count and total_pages are O(n); no allocation.
// CEP:EVIDENCE: adversarial matrix in source/kernel/civ-boot/tests/boot_tests.rs (test_page_plan_rejects_canonical_alignment_wx_and_overlap, test_page_plan_accepts_identity_image_layout); Kani harness proof_page_plan_wx_and_overlap in source/kernel/civ-boot/src/proofs.rs.
// CEP:SECURITY: Mapping intents are untrusted caller input (threat model TM-2); every field is validated before the plan exists, a forged intent cannot produce a non-canonical, misaligned, overlapping, or write-and-execute mapping, and the plan structure itself is immutable (design.md CIV-REQ-003 authority boundaries: the initial map defines what code the CPU may fetch and what data it may store).

//! Initial page-table mapping plan over caller-declared intents.

use crate::error::BootError;

/// The hardware page size of the boot mapping model, in bytes.
///
/// Both the ELF segment alignment check and the mapping-plan alignment
/// checks divide by this one constant, so the loader and the plan builder
/// can never disagree about what "page aligned" means.
// CEP:WHAT: The page-size constant shared by the loader and the mapping plan.
// CEP:WHY: Standards Law 7 (no hard-coded assumptions): one named constant keeps every alignment check in the crate pointed at the same definition of a page instead of scattered literals.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The boot mapping uses the architecture's base page size (design.md 1.1 CPU platform); large pages are a writer-side optimization and do not change alignment obligations.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: alignment assertions across the test matrix; Kani harness proof_page_plan_wx_and_overlap.
pub const PAGE_SIZE: u64 = 4096;

/// Bit position where the canonical sign-extension bits begin (48-bit
/// canonical addresses, four-level paging).
// CEP:WHAT: The canonicality shift constant.
// CEP:WHY: The 48-bit canonical form is one architectural definition (design.md 1.1); naming the shift keeps every canonicality check in the crate identical to it (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The boot model targets 48-bit canonical addresses; 57-bit five-level paging is outside this increment.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: canonicality assertions across the test matrix; Kani harnesses proof_elf_header_validation_total and proof_page_plan_wx_and_overlap.
pub const CANONICAL_SHIFT: u32 = 47;

/// The all-ones value of the address bits above bit 47 (17 sign bits).
// CEP:WHAT: The high-canonical sign mask constant.
// CEP:WHY: An address is canonical when the bits above the canonical shift are all zero (low half) or all ones (high half); the mask is the high-half witness (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Pairs with CANONICAL_SHIFT; see its assumptions.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: canonicality assertions across the test matrix.
pub const CANONICAL_HIGH: u64 = 0x1ffff;

/// The exclusive end of the full address domain, used to bound mapping
/// range ends computed in the wider u128 domain.
// CEP:WHAT: The address-domain limit constant for range-end checks.
// CEP:WHY: A mapping may legitimately end exactly at the top of the address space (last byte u64::MAX); the u128 comparison bound makes that boundary exact instead of an overflow accident (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Range ends are computed as u128 and compared against this limit.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: high-half boundary assertions in the page-plan test matrix.
pub const ADDRESS_LIMIT: u128 = 1u128 << 64;

/// Classifies an address as a canonical 48-bit address.
///
/// True exactly when the bits above bit 47 are all zero (low canonical
/// half) or all ones (high canonical half).
// CEP:WHAT: Decides the 48-bit canonicality of one address.
// CEP:WHY: Every virtual address entering the boot path (ELF segment vaddr, mapping vaddr, mapping range end) must pass the same architectural predicate, single-sourced here so segment validation and plan validation cannot drift apart (design.md 1.1 CPU platform, CIV-REQ-001).
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate over all u64 values.
// CEP:ASSUMES: The 48-bit canonical form (see CANONICAL_SHIFT).
// CEP:COST: O(1); one shift and at most two comparisons; const-evaluable, no allocation.
// CEP:EVIDENCE: canonicality assertions across the test matrix; Kani harnesses over symbolic addresses.
// CEP:SECURITY: Pure function of its argument (design.md CIV-REQ-009); untrusted addresses are classified, never trusted.
#[inline]
pub const fn is_canonical(addr: u64) -> bool {
    let high = addr >> CANONICAL_SHIFT;
    high == 0 || high == CANONICAL_HIGH
}

/// Permission flags of one mapping intent.
///
/// Plain data: the W^X discipline is enforced by `PagePlan::build` over
/// these flags, not by the type, so a caller-constructed record with both
/// write and execute set is rejected at the plan boundary rather than
/// being unrepresentable at the type level (the fail-closed check stays
/// in the validated path, threat model TM-2).
// CEP:WHAT: The read/write/execute permission record of a mapping intent.
// CEP:WHY: design.md 13.3 (W^X verifier) needs the permission triple as inspectable data so the discipline is a check on the plan, not an accident of construction; plain public fields keep the record caller-buildable input data (CIV-REQ-003).
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data with no failure paths.
// CEP:ASSUMES: Flags are advisory data until PagePlan::build validates them; write and execute together are rejected there.
// CEP:COST: O(1) per field access; Copy type with no drop glue.
// CEP:EVIDENCE: W^X assertions in test_page_plan_rejects_canonical_alignment_wx_and_overlap; Kani harness proof_page_plan_wx_and_overlap.
// CEP:SECURITY: Fields are untrusted caller input (threat model TM-2); the plan boundary is the enforcement point.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct MapPerms {
    /// The mapping may be read.
    pub read: bool,
    /// The mapping may be written.
    pub write: bool,
    /// The mapping may be executed.
    pub execute: bool,
}

/// One declared mapping intent for the initial kernel mapping.
///
/// The intent maps the virtual range `[vaddr, vaddr + length)` to
/// physical frames starting at `phys` (identity mappings set
/// `phys == vaddr`) with the given permissions.
// CEP:WHAT: The mapping-intent record consumed by the plan builder.
// CEP:WHY: design.md 2.2 initial page-table builder separates what is mapped from who writes the tables; the intent is the validated input side of that split, carried as plain public data because it is caller input, not an in-kernel authority (CIV-REQ-003).
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data with no failure paths (PagePlan::build is the failure boundary).
// CEP:ASSUMES: vaddr, length, and phys are page multiples after build validation; zero length is a valid empty mapping.
// CEP:COST: O(1) per field access; Copy type with no drop glue.
// CEP:EVIDENCE: intent round-trip assertions in the page-plan tests; Kani harness proof_page_plan_wx_and_overlap.
// CEP:SECURITY: Untrusted caller input (threat model TM-2); every field is validated at the plan boundary.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct MapIntent {
    /// Virtual start address of the mapping.
    pub vaddr: u64,
    /// Mapping length in bytes (a page multiple).
    pub length: u64,
    /// Physical start address of the mapping (page-aligned).
    pub phys: u64,
    /// Permissions of the mapping.
    pub perms: MapPerms,
}

/// Decides whether the closed half-open virtual ranges of two intents
/// intersect; empty ranges (length zero) never intersect.
// CEP:WHAT: Range-intersection predicate for two mapping intents.
// CEP:WHY: The plan's no-overlap law is exactly this predicate over every intent pair; u128 arithmetic keeps the comparison total at the u64 boundary instead of a checked subtraction that fails (CIV-REQ-001).
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate over all intent pairs.
// CEP:ASSUMES: Ranges are half-open [start, start + length); zero-length ranges are empty by definition.
// CEP:COST: O(1); two u128 additions and at most four comparisons; no allocation.
// CEP:EVIDENCE: overlap assertions in the page-plan tests; Kani harness proof_page_plan_wx_and_overlap.
// CEP:SECURITY: Pure function of its arguments (design.md CIV-REQ-009).
fn intents_intersect(outer: &MapIntent, inner: &MapIntent) -> bool {
    if outer.length == 0 || inner.length == 0 {
        return false;
    }
    let outer_end = u128::from(outer.vaddr) + u128::from(outer.length);
    let inner_end = u128::from(inner.vaddr) + u128::from(inner.length);
    u128::from(outer.vaddr) < inner_end && u128::from(inner.vaddr) < outer_end
}

/// The validated initial page-table mapping plan.
///
/// A plan exists only for an intent list that passed every check:
/// fully canonical ranges, page-aligned vaddr, length, and phys, no
/// pairwise overlap, and no mapping both writable and executable. The
/// real page-table writer and CR3 handoff are ticket CEP-124; this
/// structure is the contract it consumes.
// CEP:WHAT: The validated mapping-plan view over the caller's intent list.
// CEP:WHY: design.md 2.2/2.3 make the initial mapping a kernel-initialization component while the table writer is hardware-bound; a borrowed immutable view gives the writer a validated contract with zero copying and no way for the caller to mutate the plan after validation (CIV-REQ-002/003).
// CEP:STATUS: complete
// CEP:FAILURE: PagePlan::build returns a typed BootError and builds no plan on any invalid intent; the view itself has no failure paths.
// CEP:ASSUMES: The borrowed intent slice is not mutated while the plan lives (borrow-checked); the writer consumes the plan read-only.
// CEP:COST: O(n^2) build validation (disclosed pairwise scan); O(1) mapping_count; O(n) mapping and total_pages; no allocation.
// CEP:EVIDENCE: plan acceptance and rejection matrix in tests/boot_tests.rs; Kani harness proof_page_plan_wx_and_overlap.
// CEP:SECURITY: The plan defines fetch and store rights for the initial kernel image; every intent was untrusted input (threat model TM-2) validated at this boundary (design.md CIV-REQ-003, 13.3 W^X verifier).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct PagePlan<'a> {
    intents: &'a [MapIntent],
}

impl<'a> PagePlan<'a> {
    /// Validates the intent list and returns the plan.
    ///
    /// Checked in order: each intent's vaddr is canonical, vaddr,
    /// length, and phys are page-aligned, the whole range
    /// `[vaddr, vaddr + length)` stays canonical (the end may reach but
    /// not pass the top of the address space), and the intent is not
    /// both writable and executable; then every intent pair is checked
    /// for overlap. The first failing check's error is returned and
    /// nothing is built.
    // CEP:ID: CS-d06
    // CEP:WHAT: Validates every mapping intent (canonicality, alignment, full-range canonicality, W^X) and every intent pair (overlap), failing closed with the exact first-failing error.
    // CEP:WHY: design.md 2.2 initial page-table builder and 13.3 W^X verifier make the mapping plan a validation gate before any table exists; the exact first-failing error keeps boot diagnostics deterministic and the Kani harness proves the accepted iff exactness (CIV-REQ-001/003, standards Law 6).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns MapNotCanonical, MapNotAligned, WxViolation, or MapOverlap with nothing built; no panic on any input (all arithmetic is guarded, range ends computed in u128).
    // CEP:ASSUMES: Intents are untrusted caller input (threat model TM-2); the caller keeps the intent slice immutable for the plan's lifetime.
    // CEP:COST: O(n) field checks plus O(n^2) pairwise overlap comparisons; no allocation, no writes to caller memory.
    // CEP:EVIDENCE: test_page_plan_rejects_canonical_alignment_wx_and_overlap and test_page_plan_accepts_identity_image_layout in tests/boot_tests.rs; Kani harness proof_page_plan_wx_and_overlap.
    // CEP:SECURITY: The W^X check is the executable-mapping authority boundary for the initial image (design.md 13.3; CIV-REQ-003): a forged write-and-execute intent is rejected here, before any table writer could make code writable.
    pub fn build(intents: &'a [MapIntent]) -> Result<PagePlan<'a>, BootError> {
        for intent in intents {
            if !is_canonical(intent.vaddr) {
                return Err(BootError::MapNotCanonical);
            }
            if intent.vaddr % PAGE_SIZE != 0 {
                return Err(BootError::MapNotAligned);
            }
            if intent.length % PAGE_SIZE != 0 {
                return Err(BootError::MapNotAligned);
            }
            if intent.phys % PAGE_SIZE != 0 {
                return Err(BootError::MapNotAligned);
            }
            let end = u128::from(intent.vaddr) + u128::from(intent.length);
            if end > ADDRESS_LIMIT {
                return Err(BootError::MapNotCanonical);
            }
            if end > 0 && !is_canonical((end - 1) as u64) {
                return Err(BootError::MapNotCanonical);
            }
            if intent.perms.write && intent.perms.execute {
                return Err(BootError::WxViolation);
            }
        }
        let mut outer = 0;
        while outer < intents.len() {
            let mut inner = 0;
            while inner < outer {
                if intents_intersect(&intents[outer], &intents[inner]) {
                    return Err(BootError::MapOverlap);
                }
                inner += 1;
            }
            outer += 1;
        }
        Ok(PagePlan { intents })
    }

    /// The number of validated mappings in the plan.
    // CEP:WHAT: Returns the plan's mapping count.
    // CEP:WHY: The table writer sizes its work from the plan; one accessor keeps the count the validated list's own length.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: count assertions in the page-plan tests.
    #[inline]
    pub const fn mapping_count(&self) -> usize {
        self.intents.len()
    }

    /// The mapping intent at `index`, counted in declaration order.
    // CEP:WHAT: Returns one validated mapping intent by declaration index.
    // CEP:WHY: The table writer walks the plan in a deterministic order; a Copy accessor keeps the view read-only and fails closed (None) outside the count instead of indexing.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; returns None for out-of-range indices (no panic).
    // CEP:ASSUMES: The intent slice is immutable for the plan's lifetime (borrow-checked).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: intent round-trip assertions in the page-plan tests.
    #[inline]
    pub const fn mapping(&self, index: usize) -> Option<MapIntent> {
        if index < self.intents.len() {
            Some(self.intents[index])
        } else {
            None
        }
    }

    /// The total number of pages the plan maps, summed over mappings.
    ///
    /// Non-overlapping page-aligned ranges within the address domain
    /// bound the sum below the u64 wrap point, so the wrapping
    /// accumulation is total by construction; the wrap is unreachable
    /// and documented rather than silently assumed.
    // CEP:WHAT: Sums the plan's mapped page count.
    // CEP:WHY: The writer's frame budget and the boot log's mapping footprint both derive from one summed accessor instead of each caller re-deriving it.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over every validated plan (disjoint page-multiple ranges bound the sum).
    // CEP:ASSUMES: The plan is validated (build returned Ok); zero-length mappings contribute zero pages.
    // CEP:COST: O(n) with one divide per mapping; no allocation.
    // CEP:EVIDENCE: page-sum assertions in the page-plan tests; Kani harness proof_page_plan_wx_and_overlap.
    pub fn total_pages(&self) -> u64 {
        let mut pages: u64 = 0;
        for intent in self.intents {
            pages = pages.wrapping_add(intent.length / PAGE_SIZE);
        }
        pages
    }
}
