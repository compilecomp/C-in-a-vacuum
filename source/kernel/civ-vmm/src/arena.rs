// CEP:FILE: source/kernel/civ-vmm/src/arena.rs
// CEP:WHAT: The page-table arena over a caller-provided u64 backing: whole 512-entry tables, table 0 reserved as the root (PML4 in 4-level spaces, PML5 in 5-level spaces), an intrusive free list threaded through the first slot of free tables, exact allocation accounting (allocated plus free equals total at all times), scrubbing release, and the physical-frame model (table i is frame i at physical base i * 4096).
// CEP:WHY: design.md 4.2 requires a page-table allocator behind the address-space object; concentrating table allocation, release, and accounting in one structure makes the arena the single place where the no-partial-table and no-stale-entry obligations are enforced (design.md 4.5), and the frame model keeps every intermediate entry a real, hardware-walkable physical address instead of an opaque index (the model is mode-independent: the root is whichever top-level table the space's PageLevels names, ticket CEP-99).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: new returns VmmError::InvalidArgument for an empty backing, one not a whole number of 512-entry tables, or one beyond the u32 table-index ceiling; alloc_table returns VmmError::ArenaExhausted when no table is free and VmmError::InvalidEntry when a free-list link is corrupt; free_table returns VmmError::InvalidArgument for the reserved root or an out-of-range index and VmmError::TableNotAllocated for a double free; every failure leaves accounting unchanged; no allocation, no I/O, no panic on any input.
// CEP:ASSUMES: The backing is owned exclusively by one arena for its lifetime (borrow-enforced); the backing length equals table_count * 512, so first_slot arithmetic cannot overflow usize for any backing that exists; free-list links are arena-written values, and a corrupted link is detected by the bounded walks and surfaces as accounting drift in the popcount witness rather than a panic; released tables are scrubbed before re-entering the free list, so a reallocated table can never carry a stale entry.
// CEP:COST: construction O(backing words) for the zeroing pass plus O(tables) for the free chain; alloc_table O(1); release O(512) for the scrub; the free-list membership walk behind free_table and the popcount witness O(free tables), cycle-bounded.
// CEP:EVIDENCE: unit tests in source/kernel/civ-vmm/tests/vmm_mapping_tests.rs (arena matrix MEM-c04); Kani proofs proof_map_unmap_inverse, proof_double_map_is_transactional, proof_arena_accounting_invariant.
// CEP:SECURITY: Page-table frames are control structures (design.md 4.5 no unauthorized mapping); the arena refuses the root for release, rejects double frees, scrubs on release, and bounds every index, so a forged index cannot alias or leak table state.

//! The page-table arena.

use crate::entry::{EMPTY_ENTRY, ENTRIES_PER_TABLE, TABLE_FRAME_BYTES};
use crate::error::VmmError;

/// The reserved root table index (PML4 in a 4-level space, PML5 in a
/// 5-level space).
// CEP:WHAT: Root table index constant.
// CEP:WHY: design.md 4.2 walks start at the top-level table; reserving table 0 in the arena makes the root permanently allocated and never hand-out-able at either level count (ticket CEP-99).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The arena's caller adopts table 0 as the root of exactly one address space, walking it as the mode's top level.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm arena matrix; five-level walk matrix (MEM-c14).
// CEP:SECURITY: The root cannot be freed through the public API, so a hierarchy cannot be silently detached.
pub const ROOT_TABLE_INDEX: u32 = 0;

/// Table index of the first free-able table (everything above the root).
const FIRST_FREE_TABLE: u32 = 1;
/// Free-list link value meaning end of list.
// CEP:WHAT: Free-list end marker constant.
// CEP:WHY: Index 0 is the reserved root and never a list member, so 0 is an unambiguous terminator.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The root is never on the free list.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm free-list tests.
const LIST_END: u64 = 0;
/// Ceiling on the table count (the table index encoding is u32).
const MAX_TABLES: u32 = u32::MAX;
/// Allocation count of a fresh arena (the root is allocated by construction).
const ROOT_ALLOCATION: u64 = 1;

/// The pool of page tables backing one address space.
///
/// Table `i` occupies `backing[i * 512 .. (i + 1) * 512]` and models
/// physical frame `i`: its entries sit at physical addresses
/// `[i * 4096, (i + 1) * 4096)`. Table 0 is the reserved root PML4. Free
/// tables keep the intrusive free list in their first slot; that value is
/// never a page-table entry, because a free table is not linked into any
/// hierarchy.
// CEP:WHAT: The page-table arena over a caller-provided backing.
// CEP:WHY: design.md 4.2 page-table allocator; one owner of the backing keeps allocation, release, scrubbing, and accounting on single provable paths.
// CEP:STATUS: complete
// CEP:FAILURE: See the file header; every operation is typed-error fail-closed and accounting-preserving on failure.
// CEP:ASSUMES: Exclusive backing ownership; the frame model documented above.
// CEP:COST: See the file header.
// CEP:EVIDENCE: cargo test -p civ-vmm arena matrix (MEM-c04); Kani proofs proof_map_unmap_inverse, proof_arena_accounting_invariant.
// CEP:SECURITY: The arena is the authority on which frames are tables; the pool-exclusion rule in the address space prevents aliasing them as data pages.
#[derive(Debug)]
pub struct PageTableArena<'a> {
    /// The caller-provided table storage, `table_count * 512` words.
    tables: &'a mut [u64],
    /// Number of tables in the backing.
    table_count: u32,
    /// Head of the intrusive free list; `None` when every table is allocated.
    free_head: Option<u32>,
    /// Number of allocated tables, root included.
    allocated: u64,
}

impl<'a> PageTableArena<'a> {
    /// Validates the backing, zeroes it, and builds the free chain.
    ///
    /// The zeroing pass is a lower bound, not overhead: caller-supplied
    /// contents are unconstrained, and a deterministic fresh state (no
    /// phantom mappings) requires writing every word once. Failed
    /// validation writes nothing.
    // CEP:ID: MEM-a31
    // CEP:WHAT: Constructs the page-table arena over a caller-provided backing, zeroing every word and chaining every non-root table onto the free list.
    // CEP:WHY: design.md 4.2 page-table allocator; validating the whole-number-of-tables shape and clearing untrusted contents once, up front, discharges the no-phantom-mapping obligation for caller memory (design.md 4.5 no invalid page-table entry; standards 66.1 silence is a defect).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns VmmError::InvalidArgument for an empty backing, one whose length is not a multiple of 512, or one with more tables than the u32 index ceiling encodes; no state exists on error.
    // CEP:ASSUMES: The caller owns the backing exclusively for the arena's lifetime (borrow-enforced); the backing is untrusted memory.
    // CEP:COST: O(words) zeroing plus O(tables) chain build; O(1) validation.
    // CEP:OPTIMAL: lower-bound optimal
    // CEP:OPTPROOF: a deterministic fresh state over caller-supplied words requires writing every word once; the construction performs exactly that pass fused with the chain build, plus O(1) validation. Benchmark receipt pending the CIV-4 hardware contract (ticket CEP-91).
    // CEP:EVIDENCE: cargo test -p civ-vmm arena matrix (MEM-c04).
    // CEP:SECURITY: Uninitialized caller memory must never surface as a mapping; the zero pass is the enforcement.
    pub fn new(backing: &'a mut [u64]) -> Result<Self, VmmError> {
        let table_count = Self::validate_backing(backing)?;
        let mut arena = Self {
            tables: backing,
            table_count,
            free_head: None,
            allocated: ROOT_ALLOCATION,
        };
        arena.zero_all();
        arena.build_free_list();
        Ok(arena)
    }

    /// Allocates one free table and returns its index.
    ///
    /// The popped table is all-zero by construction: it was zeroed at
    /// construction or scrubbed at release, and popping clears the link
    /// slot. Accounting gains exactly one allocated table.
    // CEP:ID: MEM-a32
    // CEP:WHAT: Pops the free-list head and returns a zeroed table index.
    // CEP:WHY: design.md 4.2 page-table builder allocates intermediates on demand; the pop keeps the choice O(1) and the accounting exact, and the invariant that a freshly allocated table is empty is what makes rollback-by-release safe (design.md 4.5 no invalid page-table entry).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns VmmError::ArenaExhausted when the list is empty and VmmError::InvalidEntry when the head's link is corrupt (outside the table range); accounting is unchanged on every error path.
    // CEP:ASSUMES: Free-list links are arena-written; the corruption arm is the fail-closed detector for external backing writes.
    // CEP:COST: O(1): two loads, two stores, one accounting update.
    // CEP:EVIDENCE: cargo test -p civ-vmm arena matrix (MEM-c04); Kani proof proof_arena_accounting_invariant.
    // CEP:SECURITY: A hand-out table is provably empty, so an allocator cannot leak a prior mapping into a new hierarchy.
    pub fn alloc_table(&mut self) -> Result<u32, VmmError> {
        let index = match self.free_head {
            Some(index) => index,
            None => return Err(VmmError::ArenaExhausted),
        };
        let link = self.tables[Self::first_slot(index)];
        if link != LIST_END && link >= self.table_count as u64 {
            return Err(VmmError::InvalidEntry);
        }
        self.free_head = Self::link_target(link);
        self.tables[Self::first_slot(index)] = EMPTY_ENTRY;
        self.allocated += 1;
        Ok(index)
    }

    /// Releases a table the caller owns back to the free list.
    ///
    /// The table is scrubbed first: a released table carries no entries,
    /// so a later reallocation cannot inherit a stale mapping. The
    /// reserved root and out-of-range indices are refused, and an index
    /// already on the free list is a classified double free.
    // CEP:ID: MEM-a33
    // CEP:WHAT: Validates and releases one table back to the free list with scrubbing and exact accounting.
    // CEP:WHY: design.md 4.5 bans use-after-free of control structures and stale mappings; scrub-on-release plus the membership walk make both mechanically impossible through this API, and the double-free classification is typed rather than silent (standards 66.4).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns VmmError::InvalidArgument for the reserved root or an index at or beyond the table count, and VmmError::TableNotAllocated for an index already on the free list; accounting is unchanged on every error path.
    // CEP:ASSUMES: The caller owns the named table (an intermediate still linked into a live hierarchy must be unlinked by its owner first; the address space does this through its own release path after clearing the parent slot).
    // CEP:COST: O(512) scrub plus O(free tables) membership walk, cycle-bounded.
    // CEP:EVIDENCE: cargo test -p civ-vmm arena matrix (MEM-c04).
    // CEP:SECURITY: The scrub prevents a reallocated table from carrying stale mappings; the root refusal prevents hierarchy detachment.
    pub fn free_table(&mut self, index: u32) -> Result<(), VmmError> {
        if index == ROOT_TABLE_INDEX || index >= self.table_count {
            return Err(VmmError::InvalidArgument);
        }
        if self.is_on_free_list(index) {
            return Err(VmmError::TableNotAllocated);
        }
        self.release_table(index);
        Ok(())
    }

    /// Number of tables in the backing.
    // CEP:WHAT: Table-count accessor.
    // CEP:WHY: Accounting tests and exhaustion analysis need the total.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Fixed at construction.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm arena matrix (MEM-c04).
    #[inline]
    pub const fn table_count(&self) -> u32 {
        self.table_count
    }

    /// Number of allocated tables (the root is allocated by construction).
    // CEP:WHAT: Allocation-counter accessor.
    // CEP:WHY: The accounting invariant's first source; the popcount witness is the independent second source (standards 66.1 two-source discipline).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Maintained by new, alloc_table, and release.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm arena matrix (MEM-c04); Kani proof proof_arena_accounting_invariant.
    #[inline]
    pub const fn allocated_count(&self) -> u64 {
        self.allocated
    }

    /// Free tables counted by walking the list, independent of the counter.
    // CEP:WHAT: Free-popcount witness.
    // CEP:WHY: Two-source discipline: the walk counts list members directly, so counter drift becomes a detectable test failure instead of silent accounting corruption.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total, cycle-bounded walk.
    // CEP:ASSUMES: Links are arena-written; a corrupted link shortens the observed count, which the invariant check then catches.
    // CEP:COST: O(free tables).
    // CEP:EVIDENCE: cargo test -p civ-vmm arena matrix (MEM-c04); Kani proof proof_arena_accounting_invariant.
    pub fn free_popcount(&self) -> u64 {
        let mut cursor = self.free_head;
        let mut count = 0;
        while let Some(current) = cursor {
            if count > self.table_count as u64 {
                return count;
            }
            cursor = Self::link_target(self.tables[Self::first_slot(current)]);
            count += 1;
        }
        count
    }

    /// Read-only view of the whole backing (the transactionality witness).
    // CEP:WHAT: Backing witness accessor.
    // CEP:WHY: Transactionality proofs and tests compare every table word across a refused operation; one read-only witness keeps that checkable without exposing any mutation.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The witness is read-only.
    // CEP:COST: O(1) slice reference.
    // CEP:EVIDENCE: cargo test -p civ-vmm double-map transactionality (MEM-c03); Kani proof proof_double_map_is_transactional.
    // CEP:SECURITY: Read-only; callers can compare but not mutate.
    #[inline]
    pub fn backing(&self) -> &[u64] {
        self.tables
    }

    /// Physical base address of one table's frame (the model's frame map).
    // CEP:WHAT: Frame-address computation for a table index.
    // CEP:WHY: Intermediate entries must carry real frame addresses so the model's hierarchy is the one hardware would walk; the single conversion is the frame map's definition.
    // CEP:STATUS: complete
    // CEP:FAILURE: None for a valid index; the checked multiply makes the function total and panic-free even for a forged u32 index.
    // CEP:ASSUMES: Frame bases are index * 4096; for u32 indices the multiply cannot overflow u64.
    // CEP:COST: O(1) checked multiply.
    // CEP:EVIDENCE: cargo test -p civ-vmm walk tests (MEM-c03).
    pub(crate) fn frame_address(&self, index: u32) -> Result<u64, VmmError> {
        let frame = (index as u64).checked_mul(TABLE_FRAME_BYTES);
        match frame {
            Some(frame) => Ok(frame),
            None => Err(VmmError::InvalidEntry),
        }
    }

    /// Exclusive upper bound of the page-table pool in physical bytes.
    // CEP:WHAT: Pool-span accessor.
    // CEP:WHY: The address space refuses data-page mappings below this bound so control structures cannot be aliased (design.md 4.5 no invalid cross-domain aliasing).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total (the product is bounded by 2^44 for the u32 index ceiling).
    // CEP:ASSUMES: table_count is at most u32::MAX.
    // CEP:COST: O(1) multiply.
    // CEP:EVIDENCE: cargo test -p civ-vmm pool exclusion (MEM-c02).
    // CEP:SECURITY: Defines the aliasing guard's boundary.
    pub(crate) fn pool_limit(&self) -> u64 {
        (self.table_count as u64) * TABLE_FRAME_BYTES
    }

    /// Converts a decoded address field into a table index, bounds-checked.
    // CEP:WHAT: Address-to-table-index conversion with bounds validation.
    // CEP:WHY: A walk must never descend into a frame outside the arena; classifying an out-of-range address as a typed error keeps corrupted entries from escaping the pool (design.md 4.5 no invalid page-table entry).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns VmmError::InvalidEntry when the address names a frame at or beyond the arena's table count.
    // CEP:ASSUMES: The address field came from decode (4 KiB-aligned).
    // CEP:COST: O(1) shift and compare.
    // CEP:EVIDENCE: cargo test -p civ-vmm walk tests (MEM-c03).
    pub(crate) fn table_index_of(&self, addr: u64) -> Result<u32, VmmError> {
        let index = addr >> crate::entry::ADDRESS_SHIFT;
        if index >= self.table_count as u64 {
            return Err(VmmError::InvalidEntry);
        }
        Ok(index as u32)
    }

    /// Reads one entry of one table.
    // CEP:WHAT: Entry read primitive.
    // CEP:WHY: All walks read through one primitive so index arithmetic is defined once.
    // CEP:STATUS: complete
    // CEP:FAILURE: none for an in-range index and slot; walks validate indices before use (documented precondition, Law 3).
    // CEP:ASSUMES: index < table_count and slot < 512, enforced by the walk's own validation.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm walk tests.
    #[inline]
    pub(crate) fn entry(&self, index: u32, slot: u16) -> u64 {
        self.tables[Self::first_slot(index) + slot as usize]
    }

    /// Writes one entry of one table.
    // CEP:WHAT: Entry write primitive.
    // CEP:WHY: All mutations write through one primitive so rollback and transactionality share one defined path.
    // CEP:STATUS: complete
    // CEP:FAILURE: none for an in-range index and slot (documented precondition, Law 3).
    // CEP:ASSUMES: index < table_count and slot < 512, enforced by the callers' validation.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm walk tests.
    #[inline]
    pub(crate) fn set_entry(&mut self, index: u32, slot: u16, value: u64) {
        self.tables[Self::first_slot(index) + slot as usize] = value;
    }

    /// Counts occupied (nonzero) slots in one table.
    // CEP:WHAT: Occupancy-count primitive.
    // CEP:WHY: Empty-intermediate release decisions and 2 MiB overlap checks count occupied slots directly from the entries, avoiding a second accounting structure that could drift (standards 66.1 two-source discipline).
    // CEP:STATUS: complete
    // CEP:FAILURE: none for an in-range index.
    // CEP:ASSUMES: Occupancy is a nonzero raw value: transition entries (nonzero, present clear) reserve their slot exactly like present ones.
    // CEP:COST: O(512) scan.
    // CEP:EVIDENCE: cargo test -p civ-vmm unmap frees intermediates (MEM-c04); large-page overlap (MEM-c05).
    pub(crate) fn occupied_count(&self, index: u32) -> u64 {
        let base = Self::first_slot(index);
        let mut count = 0;
        for offset in 0..ENTRIES_PER_TABLE {
            if self.tables[base + offset] != EMPTY_ENTRY {
                count += 1;
            }
        }
        count
    }

    /// Releases one table unconditionally (the validated internal path).
    // CEP:WHAT: Infallible release primitive: scrubs the table, links it, pushes it, adjusts accounting.
    // CEP:WHY: The unmap path has already validated every index and cleared every parent link, so post-mutation steps must be failure-free to keep unmap transactional (a fallible step after mutation could not roll back); this primitive is that guarantee.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; precondition: the index is an allocated, unlinked table (enforced by the callers' validation, Law 3).
    // CEP:ASSUMES: allocated >= 1 (the root is always allocated).
    // CEP:COST: O(512) scrub plus O(1) link and accounting.
    // CEP:EVIDENCE: cargo test -p civ-vmm unmap frees intermediates (MEM-c04).
    // CEP:SECURITY: The scrub is the no-stale-entry enforcement at the free boundary.
    pub(crate) fn release_table(&mut self, index: u32) {
        let base = Self::first_slot(index);
        for offset in 0..ENTRIES_PER_TABLE {
            self.tables[base + offset] = EMPTY_ENTRY;
        }
        self.tables[base] = match self.free_head {
            Some(next) => next as u64,
            None => LIST_END,
        };
        self.free_head = Some(index);
        self.allocated -= 1;
    }

    /// Reports whether an index is a member of the free list.
    // CEP:WHAT: Free-list membership walk.
    // CEP:WHY: free_table's double-free classification needs to observe list membership directly instead of trusting a bitmap or counter that could drift.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total, cycle-bounded.
    // CEP:ASSUMES: Links are arena-written; a corrupt link shortens the walk, which the bounded loop keeps total.
    // CEP:COST: O(free tables).
    // CEP:EVIDENCE: cargo test -p civ-vmm double-free classification (MEM-c04).
    fn is_on_free_list(&self, index: u32) -> bool {
        let mut cursor = self.free_head;
        let mut steps = 0;
        while let Some(current) = cursor {
            if current == index {
                return true;
            }
            if steps > self.table_count {
                return false;
            }
            cursor = Self::link_target(self.tables[Self::first_slot(current)]);
            steps += 1;
        }
        false
    }

    /// First slot (entry 0) of one table in the flat backing.
    // CEP:WHAT: Table base-slot computation.
    // CEP:WHY: One definition of the table-to-word mapping keeps every index arithmetic identical.
    // CEP:STATUS: complete
    // CEP:FAILURE: none for an in-range index; the product cannot overflow usize for any backing that exists (backing length equals table_count * 512).
    // CEP:ASSUMES: index < table_count.
    // CEP:COST: O(1) multiply.
    // CEP:EVIDENCE: cargo test -p civ-vmm arena matrix.
    fn first_slot(index: u32) -> usize {
        index as usize * ENTRIES_PER_TABLE
    }

    /// Converts a free-list link value into the next index, if any.
    // CEP:WHAT: Link-decode helper.
    // CEP:WHY: The end marker and index values are one encoding; decoding in one place keeps the list protocol defined.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over every u64 link value.
    // CEP:ASSUMES: Links are arena-written (in-range or the end marker); a forged value is bounded by the callers' walks.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm free-list tests.
    fn link_target(link: u64) -> Option<u32> {
        if link == LIST_END {
            return None;
        }
        Some(link as u32)
    }

    /// Validates the backing shape and returns the table count.
    // CEP:WHAT: Backing validation helper.
    // CEP:WHY: One place decides which backings are structurally legal, so construction and documentation cannot drift apart.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns VmmError::InvalidArgument for an empty backing, a length not divisible by 512, or a table count above the u32 index ceiling.
    // CEP:ASSUMES: The backing length is a usize, so table_count * 512 always fits back into usize.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm arena matrix (MEM-c04).
    fn validate_backing(backing: &[u64]) -> Result<u32, VmmError> {
        if backing.is_empty() || !backing.len().is_multiple_of(ENTRIES_PER_TABLE) {
            return Err(VmmError::InvalidArgument);
        }
        let table_count = backing.len() / ENTRIES_PER_TABLE;
        if table_count > MAX_TABLES as usize {
            return Err(VmmError::InvalidArgument);
        }
        Ok(table_count as u32)
    }

    /// Zeroes the whole backing.
    // CEP:WHAT: Fresh-state zeroing pass.
    // CEP:WHY: Caller memory is unconstrained; a deterministic no-phantom-mapping state requires writing every word once.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: The backing length fits memory (caller-provided).
    // CEP:COST: O(words).
    // CEP:EVIDENCE: cargo test -p civ-vmm arena matrix (MEM-c04).
    fn zero_all(&mut self) {
        for word in self.tables.iter_mut() {
            *word = EMPTY_ENTRY;
        }
    }

    /// Chains every non-root table onto the free list.
    // CEP:WHAT: Free-chain construction pass.
    // CEP:WHY: LIFO order makes allocation reuse deterministic and the reverse-order build matches the intrusive protocol used at release.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over the validated table count.
    // CEP:ASSUMES: The backing is already zeroed (called after zero_all).
    // CEP:COST: O(tables).
    // CEP:EVIDENCE: cargo test -p civ-vmm arena matrix (MEM-c04).
    fn build_free_list(&mut self) {
        let mut head: Option<u32> = None;
        let mut index = self.table_count;
        while index > FIRST_FREE_TABLE {
            index -= 1;
            self.tables[Self::first_slot(index)] = match head {
                Some(next) => next as u64,
                None => LIST_END,
            };
            head = Some(index);
        }
        self.free_head = head;
    }
}
