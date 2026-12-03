// CEP:FILE: source/kernel/civ-vmm/tests/regression/scaffold.rs
// CEP:WHAT: The shared scaffolding of the regression test target: the arena and address-space builders for both paging modes, the reusable drain buffer, and the named constants (flag sets, addresses, offsets, child indices, accounting anchors, event counts) both matrix modules consume.
// CEP:WHY: One definition of the test vocabulary keeps the two matrix modules byte-consistent and keeps every literal behind a SCREAMING_SNAKE name (Law 7), so the regression quota counts tests, not duplicated scaffolding.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion in a consumer module fails the cargo test run; the scaffolding itself has no assertions.
// CEP:ASSUMES: Host test target; test-only std allocation (Box::leak stands in for kernel-owned table memory), none in the code under test; the transition flag set (not present, writable) is the legal dormant encoding pinned by tests/vmm_tests.rs (MEM-c01, MEM-c02).
// CEP:COST: O(words) per space build (the arena zeroing pass); offline otherwise.
// CEP:EVIDENCE: cargo test -p civ-vmm --test regression; results recorded in verification/evidence/test-run.log.

//! Shared scaffolding for the regression matrices.

use civ_vmm::addr::{PDPT_SHIFT, PD_SHIFT, PML4_SHIFT, PML5_SHIFT, PT_SHIFT};
use civ_vmm::arena::PageTableArena;
use civ_vmm::entry::{EMPTY_ENTRY, ENTRIES_PER_TABLE};
use civ_vmm::flags::MapFlags;
use civ_vmm::levels::PageLevels;
use civ_vmm::space::AddressSpace;
use civ_vmm::tlb::{TlbEvent, TlbEventKind, RING_CAPACITY};

/// Tables in the standard regression arena.
pub(crate) const TEST_TABLES: usize = 16;
/// Not-present-but-writable: the legal dormant transition encoding.
pub(crate) const TRANSITION: MapFlags = MapFlags {
    present: false,
    writable: true,
    user: false,
    accessed: false,
    dirty: false,
    no_execute: false,
    large_page: false,
};
/// Read-write-present: the control leaf flags.
pub(crate) const PRESENT_FLAGS: MapFlags = MapFlags {
    present: true,
    writable: true,
    user: false,
    accessed: false,
    dirty: false,
    no_execute: false,
    large_page: false,
};
/// Read-write-present with the accessed marker: the protect replacement.
pub(crate) const REPLACEMENT: MapFlags = MapFlags {
    present: true,
    writable: true,
    user: false,
    accessed: true,
    dirty: false,
    no_execute: false,
    large_page: false,
};
/// The not-present replacement: a dormant permission change.
pub(crate) const TRANSITION_REPLACEMENT: MapFlags = MapFlags {
    present: false,
    writable: false,
    user: true,
    accessed: false,
    dirty: false,
    no_execute: false,
    large_page: false,
};
/// A 4 KiB page in the low canonical half.
pub(crate) const VA_4K: u64 = 1u64 << PT_SHIFT;
/// A second 4 KiB page in the same page table.
pub(crate) const VA_4K_NEXT: u64 = 2 * (1u64 << PT_SHIFT);
/// A 4 KiB page in another PML4 slot.
pub(crate) const VA_4K_ALT: u64 = 1u64 << PML4_SHIFT;
/// A 2 MiB-aligned region in the low half.
pub(crate) const VA_2M: u64 = 1u64 << PD_SHIFT;
/// A second 2 MiB region in the same page directory.
pub(crate) const VA_2M_NEXT: u64 = 2 * (1u64 << PD_SHIFT);
/// A 1 GiB-aligned region in its own PML4 slot.
pub(crate) const VA_1G: u64 = 1u64 << PDPT_SHIFT;
/// A 2 MiB-aligned page in the upper canonical half.
pub(crate) const VA_HIGH: u64 = 0xFFFF_8000_0000_0000;
/// A 4 KiB-aligned five-level-only page (PML5 index one).
pub(crate) const VA_5L_4K: u64 = (1u64 << PML5_SHIFT) + (1u64 << PT_SHIFT);
/// A 1 GiB-aligned region in another PML4 slot.
pub(crate) const VA_1G_NEXT: u64 = (1u64 << PDPT_SHIFT) + (1u64 << PML4_SHIFT);
/// A 2 MiB-aligned five-level-only page.
pub(crate) const VA_5L_2M: u64 = (1u64 << PML5_SHIFT) + (1u64 << PML4_SHIFT);
/// A 1 GiB-aligned five-level-only page.
pub(crate) const VA_5L_1G: u64 = 1u64 << PML5_SHIFT;
/// A 4 KiB-aligned physical page above the pool.
pub(crate) const PA_4K: u64 = 0x0000_0000_0010_0000;
/// A 2 MiB-aligned physical page above the pool.
pub(crate) const PA_2M: u64 = 0x0000_0000_0040_0000;
/// A 1 GiB-aligned physical page above the pool.
pub(crate) const PA_1G: u64 = 0x0000_0004_0000_0000;
/// A 4 KiB misalignment offset.
pub(crate) const MIS_4K: u64 = 1u64 << PT_SHIFT;
/// A 2 MiB misalignment offset.
pub(crate) const MIS_2M: u64 = 1u64 << PD_SHIFT;
/// Just above the low canonical half.
pub(crate) const NON_CANONICAL: u64 = 1u64 << 47;
/// Index of the middle child of a split.
pub(crate) const MIDDLE_CHILD: u64 = 256;
/// Index of the last child of a split.
pub(crate) const LAST_CHILD: u64 = 511;
/// Fresh tables one 4 KiB map allocates in 4-level mode.
pub(crate) const FRESH_4K_4L: u64 = 3;
/// Fresh tables one 2 MiB map allocates in 4-level mode.
pub(crate) const FRESH_2M_4L: u64 = 2;
/// Fresh tables one 1 GiB map allocates in 4-level mode.
pub(crate) const FRESH_1G_4L: u64 = 1;
/// One additional fresh table a split allocates.
pub(crate) const SPLIT_FRESH: u64 = 1;
/// Allocated tables of a fresh arena (the root).
pub(crate) const ROOT_ALLOCATED: u64 = 1;
/// One pending event.
pub(crate) const ONE_PENDING: usize = 1;
/// Two pending events (two protects).
pub(crate) const TWO_PENDING: usize = 2;
/// Index of the oldest event in a drained buffer.
pub(crate) const FIRST_EVENT: usize = 0;
/// Entries per table (the scan bound of the fill loops).
pub(crate) const TABLE_SLOTS: u64 = ENTRIES_PER_TABLE as u64;
/// Byte size of one 4 KiB frame (the child stride).
pub(crate) const FRAME_BYTES: u64 = 1u64 << PT_SHIFT;
/// The ring capacity (the ring-fill loop bound).
pub(crate) const RING_SLOTS: usize = RING_CAPACITY;

/// Builds a 4-level space over leaked test memory.
// CEP:WHAT: Builds a fresh 4-level address space over leaked test memory.
// CEP:WHY: Shared regression scaffolding; the deliberate leak stands in for kernel-owned table memory while the code under test stays allocation-free.
// CEP:STATUS: complete
// CEP:FAILURE: A failing arena validation aborts the cargo test run.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: O(words) per build (the arena zeroing pass).
// CEP:EVIDENCE: cargo test -p civ-vmm --test regression.
pub(crate) fn space(tables: usize) -> AddressSpace<'static> {
    let words = tables * ENTRIES_PER_TABLE;
    let backing: &'static mut [u64] = Box::leak(vec![EMPTY_ENTRY; words].into_boxed_slice());
    AddressSpace::new(PageTableArena::new(backing).expect("test arena must be valid"))
}

/// Builds a 5-level space over leaked test memory.
// CEP:WHAT: Builds a fresh 5-level address space over leaked test memory.
// CEP:WHY: The walk geometry differs per paging mode, so the regression matrices need both constructors.
// CEP:STATUS: complete
// CEP:FAILURE: A failing arena validation aborts the cargo test run.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: O(words) per build (the arena zeroing pass).
// CEP:EVIDENCE: cargo test -p civ-vmm --test regression.
pub(crate) fn space5(tables: usize) -> AddressSpace<'static> {
    let words = tables * ENTRIES_PER_TABLE;
    let backing: &'static mut [u64] = Box::leak(vec![EMPTY_ENTRY; words].into_boxed_slice());
    AddressSpace::new_with_levels(
        PageTableArena::new(backing).expect("test arena must be valid"),
        PageLevels::Five,
    )
}

/// Builds a reusable drain buffer of the ring capacity.
// CEP:WHAT: Drain buffer helper.
// CEP:WHY: Event-discipline assertions need a capacity-sized buffer without repeating the initializer.
// CEP:STATUS: complete
// CEP:FAILURE: none; total helper.
// CEP:ASSUMES: The buffer only holds drained events.
// CEP:COST: O(RING_CAPACITY) per build.
// CEP:EVIDENCE: cargo test -p civ-vmm --test regression.
pub(crate) fn drain_buffer() -> [TlbEvent; RING_CAPACITY] {
    [TlbEvent {
        va: 0,
        kind: TlbEventKind::Unmapped,
    }; RING_CAPACITY]
}
