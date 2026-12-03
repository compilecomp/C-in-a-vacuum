// CEP:FILE: source/kernel/civ-vmm/tests/iommu/scaffold.rs
// CEP:WHAT: Adversarial-dominant test matrix for the IOMMU second-level surface (ticket CEP-101): the device mapping matrix (constructor mode validation, the full map_iova argument-refusal ladder with byte-equality transactionality, pool and encodable-window and canonical boundary addresses, the double-map refusal, arena-exhaustion rollback, the map/unmap round trip with accounting and window-confusion refusals), the translate fail-closed matrix (ungranted refusals at the 0/1/first/last/MAX boundaries, covering-leaf offsets, window identity boundaries at 0/1/N-1/N, revoked windows, the total query), the DMA window matrix (the grant validation ladder including the zero/one/N-1/N/N+1 length and extent and low-half boundary classes, window-over-window and window-over-page overlap refusals, the registry capacity boundary, revocation round trips, absent and misaligned and ring-full revocations), and the device ring matrix (the exactly-one-event discipline, FIFO drains, generation accounting, the undersized buffer, and the ring-full abort with byte-identical state).
// CEP:WHY: Standards 61.1 (the happy path is a lie) and 61.4 (reality curve) require worst-case-dominant coverage; design.md 4.5 (no unauthorized DMA access) and design.md 5.4 (the explicit DMA mapping subsystem) make ungranted translation, pool-aliased or unencodable or window-confused grants, the registry and ring capacity boundaries, and the pre-mutation invalidation ordering the properties that must be pinned before the kernel trusts the device translation boundary.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation for scaffolding, none in the code under test; the standard arena of TEST_TABLES tables places the pool limit at 0xE000, which every device physical address above the pool clears.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-vmm; results recorded in verification/evidence/test-run.log.
// CEP:SECURITY: Scenarios model threat-model TM-2 adversaries: ungranted device addresses, pool-aliasing and window-confused grants, non-canonical and misaligned and overflowing arguments, full registries and rings, and revoked-window reuse.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-vmm DeviceSpace, DmaPermissions, DmaWindow, the window registry, and IotlbRing
// CEP:TEST-QUOTA: 4 named scenario families in this file (device mapping matrix MEM-c18, translate fail-closed matrix MEM-c19, DMA window matrix MEM-c20, device ring matrix MEM-c21); Kani harnesses per src/proofs_iommu.rs, src/proofs_iommu_txn.rs, and src/proofs_iommu_window.rs (12 harnesses MEM-b23 through MEM-b34); targeted fuzz harness deferred to the cep_hunt infrastructure (ticket CEP-90), with Kani bounded proofs as the declared substitute within their bounds
// CEP:TEST-DISTRIBUTION: dominated by worst-case and adversarial scenarios (refusals, aborts, capacity boundaries, ungranted translations); happy paths appear only as round-trip baselines inside adversarial families
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3, 50 tests per confirmed bug)
// CEP:TEST-EVIDENCE: cargo test -p civ-vmm; results recorded in verification/evidence/test-run.log

//! Adversarial tests for the IOMMU second-level surface.

use civ_vmm::addr::{OFFSET_MASK, SIGN_BIT};
use civ_vmm::arena::PageTableArena;
use civ_vmm::dma::{DmaPermissions, MAX_DMA_WINDOWS};
use civ_vmm::entry::{EMPTY_ENTRY, ENTRIES_PER_TABLE, TABLE_FRAME_BYTES};
use civ_vmm::iommu::DeviceSpace;
use civ_vmm::iotlb::{IotlbEvent, IotlbEventKind, IOTLB_RING_CAPACITY};

/// Tables in the standard test arena: the root plus free tables for four
/// complete 4 KiB device walks (the boundary matrix maps one page in each
/// of four distinct top-level chains) and the ring-fill pages.
pub(crate) const TEST_TABLES: usize = 14;
/// Tables for the exhaustion scenario: the root plus two of the three
/// tables a deepest 4 KiB device walk needs, so the walk fails at the PT
/// level.
pub(crate) const EXHAUST_4K_TABLES: usize = 3;
/// Allocated tables of a fresh arena (the root).
pub(crate) const ROOT_ALLOCATED: u64 = 1;
/// Fresh tables one 4 KiB device map allocates (PDPT, PD, PT).
pub(crate) const FRESH_4K_TABLES: u64 = 3;
/// Read-write device permissions (the bidirectional baseline).
pub(crate) const RW_PERM: DmaPermissions = DmaPermissions {
    read: true,
    write: true,
};
/// Read-only device permissions (the device-read direction).
pub(crate) const RO_PERM: DmaPermissions = DmaPermissions {
    read: true,
    write: false,
};
/// Write-only device permissions (the refused unencodable direction).
pub(crate) const WO_PERM: DmaPermissions = DmaPermissions {
    read: false,
    write: true,
};
/// Empty device permissions (the refused vacuous grant).
pub(crate) const EMPTY_PERM: DmaPermissions = DmaPermissions {
    read: false,
    write: false,
};
/// A canonical 4 KiB-aligned device page in the low half.
pub(crate) const IOVA_PAGE: u64 = 0x0000_0000_0000_1000;
/// The next device page after IOVA_PAGE (same page table).
pub(crate) const IOVA_PAGE_NEXT: u64 = IOVA_PAGE + TABLE_FRAME_BYTES;
/// A 4 KiB-misaligned variant of IOVA_PAGE.
pub(crate) const IOVA_MISALIGNED: u64 = IOVA_PAGE + 1;
/// The first address past the low canonical half (bit 47 alone).
pub(crate) const IOVA_NON_CANONICAL: u64 = 1u64 << SIGN_BIT;
/// The last 4 KiB-aligned page of the low canonical half.
pub(crate) const IOVA_LAST_LOW: u64 = IOVA_NON_CANONICAL - TABLE_FRAME_BYTES;
/// The canonical upper-half base (page-table device pages live here too).
pub(crate) const IOVA_UPPER: u64 = 0xFFFF_8000_0000_0000;
/// The aligned canonical top of the address space.
pub(crate) const IOVA_MAX_ALIGNED: u64 = !OFFSET_MASK;
/// The last in-page offset.
pub(crate) const IN_PAGE_LAST: u64 = OFFSET_MASK;
/// A 4 KiB-aligned physical page above the pool of the standard arena.
pub(crate) const PA_4K: u64 = 0x0000_0000_0001_0000;
/// A 4 KiB-misaligned variant of PA_4K.
pub(crate) const PA_MISALIGNED: u64 = PA_4K + 1;
/// A physical address with bits above the encodable window.
pub(crate) const PA_OVERFLOW: u64 = u64::MAX;
/// A physical address inside the page-table pool (frame one).
pub(crate) const PA_IN_POOL: u64 = TABLE_FRAME_BYTES;
/// The exclusive pool limit of the standard arena (the first valid pa).
pub(crate) const PA_POOL_LIMIT: u64 = (TEST_TABLES as u64) * TABLE_FRAME_BYTES;
/// The last encodable physical page (the top of the 52-bit window).
pub(crate) const PA_WINDOW_TOP: u64 = 0x000F_FFFF_FFFF_F000;
/// A 4 KiB-misalignment offset inside a window base.
pub(crate) const BASE_MISALIGN: u64 = 4;
/// A canonical, 4 KiB-aligned window base above the pool.
pub(crate) const WINDOW_BASE: u64 = 0x0000_0000_0100_0000;
/// Pages in the standard window grant.
pub(crate) const WINDOW_PAGES: u64 = 3;
/// The standard window length in bytes (a whole number of pages).
pub(crate) const WINDOW_LENGTH: u64 = WINDOW_PAGES * TABLE_FRAME_BYTES;
/// The first device address past the standard window.
pub(crate) const WINDOW_END: u64 = WINDOW_BASE + WINDOW_LENGTH;
/// A disjoint window base for coexistence and capacity scenarios.
pub(crate) const WINDOW_ALT_BASE: u64 = 0x0000_0000_0200_0000;
/// Stride between the one-page windows of the registry capacity family.
pub(crate) const CAPACITY_STRIDE: u64 = 2 * TABLE_FRAME_BYTES;
/// Length of one page (the capacity family's window length).
pub(crate) const ONE_PAGE: u64 = TABLE_FRAME_BYTES;
/// Two pages (the boundary-exact window length).
pub(crate) const TWO_PAGES: u64 = 2 * TABLE_FRAME_BYTES;
/// Three pages (the boundary-spilling window length).
pub(crate) const THREE_PAGES: u64 = 3 * TABLE_FRAME_BYTES;
/// A window base whose grant would cross the low canonical half.
pub(crate) const WINDOW_SPILL_BASE: u64 = IOVA_NON_CANONICAL - TWO_PAGES;
/// Pages mapped for the ring-full family: the ring capacity plus the one
/// whose unmap must be refused while the ring is full.
pub(crate) const RING_PAGES: usize = IOTLB_RING_CAPACITY + 1;
/// Offset of the blocked page inside the ring-fill family.
pub(crate) const BLOCKED_PAGE: usize = IOTLB_RING_CAPACITY;
/// Index of the oldest event in a drained buffer.
pub(crate) const FIRST_EVENT: usize = 0;
/// Index of the second event in a drained buffer.
pub(crate) const SECOND_EVENT: usize = 1;
/// One pending event.
pub(crate) const ONE_PENDING: usize = 1;
/// Two pending events.
pub(crate) const TWO_PENDING: usize = 2;
/// Generation after exactly one non-empty drain.
pub(crate) const ONE_GENERATION: u64 = 1;
/// Generation after exactly two non-empty drains.
pub(crate) const TWO_GENERATIONS: u64 = 2;
/// Generation after exactly three non-empty drains.
pub(crate) const THREE_GENERATIONS: u64 = 3;
/// The last registry slot index.
pub(crate) const LAST_REGISTRY_SLOT: usize = MAX_DMA_WINDOWS - 1;

/// Builds a device space over a leaked backing of the given table count.
// CEP:WHAT: Builds a fresh device space over leaked test memory.
// CEP:WHY: Shared test scaffolding; the deliberate leak stands in for kernel-owned second-level table memory while the code under test stays allocation-free.
// CEP:STATUS: complete
// CEP:FAILURE: A failing arena validation aborts the cargo test run.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: O(words) per build (the arena zeroing pass).
// CEP:EVIDENCE: cargo test -p civ-vmm device matrices.
pub(crate) fn build_device(tables: usize) -> DeviceSpace<'static> {
    let words = tables * ENTRIES_PER_TABLE;
    let backing: &'static mut [u64] = Box::leak(vec![EMPTY_ENTRY; words].into_boxed_slice());
    DeviceSpace::new(PageTableArena::new(backing).expect("test arena must be valid"))
}

/// Builds a bare arena over a leaked backing for constructor validation.
// CEP:WHAT: Builds a fresh arena without adopting it.
// CEP:WHY: The mode-validated constructor consumes the arena by value, so its refusal path needs a dedicated arena per attempt.
// CEP:STATUS: complete
// CEP:FAILURE: A failing arena validation aborts the cargo test run.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding.
// CEP:COST: O(words) per build.
// CEP:EVIDENCE: cargo test -p civ-vmm device mapping matrix (MEM-c18).
pub(crate) fn build_arena(tables: usize) -> PageTableArena<'static> {
    let words = tables * ENTRIES_PER_TABLE;
    let backing: &'static mut [u64] = Box::leak(vec![EMPTY_ENTRY; words].into_boxed_slice());
    PageTableArena::new(backing).expect("test arena must be valid")
}

/// Copies the whole backing for byte-equality transactionality asserts.
// CEP:WHAT: Backing snapshot helper.
// CEP:WHY: Transactionality properties compare every table word across a refused device operation.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; test-side allocation only.
// CEP:COST: O(words) per snapshot.
// CEP:EVIDENCE: cargo test -p civ-vmm device matrices.
pub(crate) fn snapshot(device: &DeviceSpace<'_>) -> Vec<u64> {
    device.arena().backing().to_vec()
}

/// Builds a reusable drain buffer of the device ring capacity.
// CEP:WHAT: Device drain buffer helper.
// CEP:WHY: Every drain scenario needs a capacity-sized event buffer without repeating the initializer.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The buffer only holds drained events.
// CEP:COST: O(IOTLB_RING_CAPACITY) per build.
// CEP:EVIDENCE: cargo test -p civ-vmm device ring matrix (MEM-c21).
pub(crate) fn drain_buffer() -> [IotlbEvent; IOTLB_RING_CAPACITY] {
    [IotlbEvent {
        iova: 0,
        kind: IotlbEventKind::DmaUnmapped,
    }; IOTLB_RING_CAPACITY]
}
