// CEP:FILE: source/kernel/civ-vmm/src/iommu.rs
// CEP:WHAT: The device-facing address space of the IOMMU second-level surface (ticket CEP-101): the DeviceSpace over the shared PageTableArena model (a 4-level AddressSpace plus the device invalidation ring and the DMA window registry), the constructor pair (the plain 4-level adoption and the mode-validated constructor that refuses every non-Four mode), the device-page operations map_iova and unmap_iova (4 KiB only, over the shared walk engine's mapping and unmapping steps with the device's own invalidation ring and the window-confusion refusals), and the translation queries translate (typed, fail-closed outside grants) and query_iova (total).
// CEP:WHY: design.md 4.5 (no unauthorized DMA access, per the rev 1.1 4.5 memory-correctness list) and design.md 5.4.1 (all device DMA mediated by an explicit mapping subsystem) require device-facing address spaces whose translation authority is exactly the granted set: the second-level tables live in the SAME arena model, are encoded by the same entry codec, and are walked by the same engine discipline as the CPU spaces (no forked walker), while the fail-closed translate (NotMapped outside every grant, InvalidEntry for structurally non-device-minted leaves, pool-frame targets refused) is the integration point that discharges the no-unauthorized-DMA-access obligation mechanically.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: map_iova returns typed VmmErrors for every refused argument (InvalidDmaPermission, NonCanonical, Unaligned, InvalidAddress, PaInPool, Overlap for a window-covered address) plus the engine's classifications (DoubleMap, Overlap, ArenaExhausted with full rollback) and mutates nothing on every error path; unmap_iova returns NonCanonical, Unaligned, GranularityMismatch (a window covers the address), NotMapped, InvalidEntry, GranularityMismatch and InvalidEntry from the walk, and IotlbFull (the abort precedes any mutation); translate returns NonCanonical, the walk's structural refusals, NotMapped outside every grant, and InvalidEntry for a leaf the device-minting discipline could not have produced; query_iova is total; no allocation, no I/O, no panic on any input.
// CEP:ASSUMES: 4-level paging is the only IOMMU mode in this model (the constructor refuses every other PageLevels value; the LA57 5-level second-level walk is a documented follow-up that ticket CEP-99's mode machinery already provides, and the CR4.LA57-derived mode decision stays with the caller at port scope); the user bit of the entry encoding reads as "device may access", so every device-minted leaf carries USER set (a crafted leaf without it is structurally non-device-minted and translate classifies it with InvalidEntry instead of honoring it), and the MapFlags mapping of a DmaPermissions grant is present = read, writable = write, user = true, accessed = dirty = no_execute = large_page = false (devices have no execute permission and the model sets no A/D markers); device pages are 4 KiB only in this increment (2 MiB device pages are a documented follow-up, so a covering leaf at any other shift is InvalidEntry); one arena backs exactly one device space (borrow-enforced, the same single-owner rule as AddressSpace; a shared multi-space table allocator is port scope); the walk engine's pub(crate) steps (map_leaf_entry, walk_covering, resolve_unmap_target, clear_leaf_release_upward) are the entire mutation and read path of the second-level tables, so the device surface cannot drift from the CPU surface.
// CEP:COST: map_iova is O(index_count) walks with O(fresh tables) allocation and rollback on error; unmap_iova is O(index_count) walks plus O(levels * 512) worst-case release scans; translate and query_iova are O(index_count) walks plus O(windows) on the window probe path; construction is O(1) over the validated arena; all operations allocation-free.
// CEP:EVIDENCE: unit tests in source/kernel/civ-vmm/tests/iommu/ (matrices MEM-c18 through MEM-c21); Kani harnesses in src/proofs_iommu.rs, src/proofs_iommu_txn.rs, and src/proofs_iommu_window.rs (MEM-b23 through MEM-b34, registered UNVERIFIED pending the central run).
// CEP:SECURITY: The device space is the DMA translation boundary of the memory authority model (design.md 4.5, 5.4, 9.2; threat model TM-2): every iova, pa, permission set, and window argument is untrusted input validated before any mutation, physical addresses inside the page-table pool are refused at map time and refused again as translation targets at translate time, and an address outside every grant fails closed.

//! The device-facing address space over the page-table arena.

use crate::addr::{is_canonical, OFFSET_MASK, PT_SHIFT};
use crate::arena::PageTableArena;
use crate::dma::{DmaPermissions, DmaWindowTable};
use crate::entry::{decode, encode, ADDRESS_MASK};
use crate::error::VmmError;
use crate::flags::MapFlags;
use crate::iotlb::{IotlbEvent, IotlbEventKind, IotlbRing};
use crate::levels::PageLevels;
use crate::space::AddressSpace;
use crate::walk::WalkChain;

/// Walk depth of the page-table level (the 4 KiB leaf level of the only
/// supported IOMMU mode).
// CEP:WHAT: Device leaf depth constant.
// CEP:WHY: The 4-level IOMMU mode walks PML4, PDPT, PD, PT, so the leaf target depth is index_count minus one; one named constant keeps every device-page operation naming the same depth (the mode is fixed at construction, so the depth is a constant, not a mode-dependent value).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The device space is always in the Four mode (constructor-validated).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm device mapping matrix (MEM-c18).
const DEVICE_LEAF_DEPTH: usize = PageLevels::Four.index_count() - 1;

/// One device-facing address space: the second-level page tables over the
/// arena (an [`AddressSpace`] locked to 4-level mode), the device
/// invalidation ring, and the DMA window registry.
// CEP:WHAT: The device address space structure.
// CEP:WHY: design.md 5.4.1's device-facing address spaces over the same arena model; composing the validated AddressSpace (instead of forking the walk engine) makes every second-level table operation share the CPU engine's transactional, rollback, and release discipline by construction, and owning the device ring and window registry in one structure makes the no-unauthorized-DMA and exactly-one-event obligations properties of the type.
// CEP:STATUS: complete
// CEP:FAILURE: See the file header; typed errors with unchanged state on every path.
// CEP:ASSUMES: Single-owner discipline over the arena (borrow-enforced); the space's mode is Four for its whole lifetime.
// CEP:COST: See the file header.
// CEP:EVIDENCE: cargo test -p civ-vmm (MEM-c18 through MEM-c21); Kani harnesses MEM-b23 through MEM-b34.
// CEP:SECURITY: The single device-translation authority over the arena (design.md 4.5, 5.4).
#[derive(Debug)]
pub struct DeviceSpace<'a> {
    /// The second-level page tables (a 4-level space over the arena).
    pub(crate) space: AddressSpace<'a>,
    /// The pending device invalidation events.
    pub(crate) iotlb: IotlbRing,
    /// The granted DMA windows.
    pub(crate) windows: DmaWindowTable,
}

impl<'a> DeviceSpace<'a> {
    /// Adopts an arena as a 4-level device address space.
    ///
    /// The arena's table 0 becomes this device space's root PML4, walked
    /// by the shared engine exactly as a CPU 4-level space is; the device
    /// invalidation ring starts empty and no window is granted.
    // CEP:ID: MEM-a79
    // CEP:WHAT: Device-space constructor over a validated arena (the 4-level IOMMU mode).
    // CEP:WHY: ticket CEP-101 requires device-facing address spaces over the same arena model; adopting the validated arena into a Four-mode AddressSpace is total (the arena already validated the backing), so construction cannot fail partially, and the mode is the model's only IOMMU mode.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total (the arena has already validated the backing).
    // CEP:ASSUMES: The arena is not shared with another space (borrow-enforced).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm device mapping matrix (MEM-c18).
    // CEP:SECURITY: A fresh device space grants nothing: no page mapping, no window, no pending invalidation.
    pub fn new(arena: PageTableArena<'a>) -> Self {
        Self {
            space: AddressSpace::new_with_levels(arena, PageLevels::Four),
            iotlb: IotlbRing::new(),
            windows: DmaWindowTable::new(),
        }
    }

    /// Adopts an arena as a device address space of the requested paging
    /// mode, refusing every mode but 4-level.
    ///
    /// This mirrors [`AddressSpace::new_with_levels`] in shape so callers
    /// can thread the same CR4-derived mode parameter they use for CPU
    /// spaces, but 4-level paging is the only IOMMU mode in this model:
    /// a `Five` (LA57) request is refused fail-closed with
    /// [`VmmError::InvalidArgument`] rather than silently downgraded or
    /// upgraded. The LA57 5-level second-level walk is a documented
    /// follow-up; the mode machinery (ticket CEP-99's `PageLevels`,
    /// `from_la57`, and `from_cr4`) already exists for it.
    // CEP:ID: MEM-a80
    // CEP:WHAT: Mode-validated device-space constructor: refuses every paging mode except the 4-level IOMMU mode.
    // CEP:WHY: ticket CEP-101 names construction "validated like AddressSpace::new_with_levels" with 4-level as the only mode: validating the mode at the boundary means a forged or future mode value cannot select a 5-level second-level walk over 4-level tables (design.md 4.5 fail closed on untrusted input), and the refusal is typed instead of a silent mode change.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns VmmError::InvalidArgument for any mode other than PageLevels::Four; no state exists on error.
    // CEP:ASSUMES: The mode parameter came from the caller's CR4.LA57 detection (port scope); the 5-level second-level walk is ticket CEP-99's follow-up scope, recorded here as the cross-reference.
    // CEP:COST: O(1): one mode comparison.
    // CEP:EVIDENCE: cargo test -p civ-vmm device mapping matrix (MEM-c18).
    // CEP:SECURITY: The mode cannot be forged from a contradictory parameter; both arms of the mode value fail closed or adopt exactly the supported mode.
    pub fn new_with_levels(
        arena: PageTableArena<'a>,
        levels: PageLevels,
    ) -> Result<Self, VmmError> {
        if levels != PageLevels::Four {
            return Err(VmmError::InvalidArgument);
        }
        Ok(Self {
            space: AddressSpace::new_with_levels(arena, levels),
            iotlb: IotlbRing::new(),
            windows: DmaWindowTable::new(),
        })
    }

    /// Maps one 4 KiB device page: the device address `iova` translates to
    /// the physical page `pa` with the given permissions.
    ///
    /// The permissions must be representable (read required; write-only
    /// and empty grants are refused), the device address must be 48-bit
    /// canonical and 4 KiB aligned, the physical address must be inside
    /// the encodable window and outside the page-table pool (a device
    /// page must not alias a page-table frame), and the address must not
    /// lie inside a granted DMA window (the window owns its range). The
    /// mapping itself runs through the shared walk engine at the page
    /// table depth, so an occupied leaf is a [`VmmError::DoubleMap`], a
    /// coarser covering leaf is an [`VmmError::Overlap`], and arena
    /// exhaustion rolls back every fresh table. Grants queue no
    /// invalidation event.
    // CEP:ID: MEM-a81
    // CEP:WHAT: Maps one 4 KiB device page with the device argument ladder (permission, canonicality, alignment, encodable window, pool exclusion, window-conflict) over the shared leaf-mapping engine with rollback.
    // CEP:WHY: design.md 4.2's page mapper over the device surface and design.md 4.5's no unauthorized DMA access and no invalid cross-domain aliasing: every untrusted argument is classified before any allocation or write, pool exclusion keeps page-table frames out of the device's reachable set, and the window-conflict refusal keeps the two grant classes mutually exclusive so translation is never ambiguous.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidDmaPermission, NonCanonical, Unaligned, InvalidAddress, PaInPool, or Overlap (a window covers the address) for refused arguments; the engine's DoubleMap, Overlap, and ArenaExhausted (with full rollback) classifications; state is unchanged on every error path.
    // CEP:ASSUMES: The MapFlags mapping of a DmaPermissions grant is documented in the file header (present = read, writable = write, user = device may access, no A/D, no execute, no PS); slot occupancy is a nonzero raw value.
    // CEP:COST: O(index_count) walk, O(1) leaf write, O(1) per fresh-table link; rollback O(fresh tables * 512).
    // CEP:EVIDENCE: cargo test -p civ-vmm device mapping matrix (MEM-c18); Kani harnesses proof_map_unmap_iova_inverse and proof_iova_map_refuses_pool_frames.
    // CEP:SECURITY: Pool exclusion, double-map refusal, and the window-conflict refusal are the unauthorized-device-mapping guards (design.md 4.5, threat model TM-2).
    pub fn map_iova(
        &mut self,
        iova: u64,
        pa: u64,
        permissions: DmaPermissions,
    ) -> Result<(), VmmError> {
        permissions.validate()?;
        if !is_canonical(iova) {
            return Err(VmmError::NonCanonical);
        }
        if (iova & OFFSET_MASK) != 0 {
            return Err(VmmError::Unaligned);
        }
        if (pa & !ADDRESS_MASK) != 0 {
            return Err(VmmError::InvalidAddress);
        }
        if pa < self.space.arena.pool_limit() {
            return Err(VmmError::PaInPool);
        }
        if self.windows.covers(iova) {
            return Err(VmmError::Overlap);
        }
        let leaf_flags = MapFlags {
            present: permissions.read,
            writable: permissions.write,
            user: true,
            accessed: false,
            dirty: false,
            no_execute: false,
            large_page: false,
        };
        let leaf = encode(pa, leaf_flags)?;
        self.space.map_leaf_entry(iova, leaf, DEVICE_LEAF_DEPTH)
    }

    /// Unmaps one 4 KiB device page and returns its old physical address
    /// and permissions.
    ///
    /// The device address must be 48-bit canonical and 4 KiB aligned; an
    /// address a DMA window covers is a
    /// [`VmmError::GranularityMismatch`] (the window is the coarser grant
    /// class covering the page). Exactly one `DmaUnmapped` invalidation
    /// event is queued on the device ring before the entry is cleared; a
    /// full ring aborts with [`VmmError::IotlbFull`] and mutates nothing.
    /// Newly empty intermediate tables are released upward along the
    /// recorded walk chain through the shared engine step, so the arena
    /// accounting returns to the pre-mapping baseline when the last page
    /// under a hierarchy branch goes away.
    // CEP:ID: MEM-a82
    // CEP:WHAT: Unmaps one 4 KiB device page transactionally: the window-granularity classification, the shared read-only target resolution, one pre-mutation DmaUnmapped enqueue on the device ring, then the shared clear-and-release step.
    // CEP:WHY: design.md 4.5 no stale mapping after required invalidation (the pre-mutation enqueue on the device ring) and design.md 5.4.3 (unmap completion requires the IOMMU invalidation); the shared resolve-then-clear engine steps keep the device unmap byte-identical in discipline with the CPU unmap paths at the same depth, which is the ticket's "walked by the same discipline" requirement.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns NonCanonical, Unaligned, GranularityMismatch (a window covers the address), NotMapped when any walk level or the leaf is absent, GranularityMismatch or InvalidEntry from the walk's granularity and structural classification, or IotlbFull (the abort precedes any mutation); state is unchanged on every error path.
    // CEP:ASSUMES: The returned permissions are the decode view of the leaf (read = present, write = writable); the returned MapFlags-to-DmaPermissions mapping is exact for device-minted leaves.
    // CEP:COST: O(index_count) walk plus O(levels * 512) worst-case occupancy scans and scrubs; O(1) leaf clear.
    // CEP:EVIDENCE: cargo test -p civ-vmm device mapping matrix (MEM-c18); Kani harnesses proof_map_unmap_iova_inverse, proof_exactly_one_iotlb_event, and proof_unmap_iova_ring_full_transactional.
    // CEP:SECURITY: The pre-mutation enqueue is the fail-closed device-invalidation ordering; no device unmap can complete without its queued event.
    pub fn unmap_iova(&mut self, iova: u64) -> Result<(u64, DmaPermissions), VmmError> {
        if !is_canonical(iova) {
            return Err(VmmError::NonCanonical);
        }
        if (iova & OFFSET_MASK) != 0 {
            return Err(VmmError::Unaligned);
        }
        if self.windows.covers(iova) {
            return Err(VmmError::GranularityMismatch);
        }
        let mut chain = WalkChain::empty();
        let (table, slot, pa, flags) =
            self.space
                .resolve_unmap_target(iova, DEVICE_LEAF_DEPTH, &mut chain)?;
        self.iotlb.enqueue(iova, IotlbEventKind::DmaUnmapped)?;
        self.space
            .clear_leaf_release_upward(&chain, table, slot, DEVICE_LEAF_DEPTH);
        Ok((
            pa,
            DmaPermissions {
                read: flags.present,
                write: flags.writable,
            },
        ))
    }

    /// Translates one device address: returns the physical page it maps to
    /// plus the permission bits, or the typed fail-closed refusal.
    ///
    /// The device address must be 48-bit canonical (any offset inside the
    /// page is fine: the answer is the covering leaf's page base, the
    /// covering-leaf contract of [`AddressSpace::query`]). The
    /// second-level tables are walked read-only through the shared
    /// covering-walk; a covering leaf answers with its page base and the
    /// device permission view of its bits, a structurally non-device leaf
    /// (a large leaf, a user-clear leaf, or a leaf naming a page-table
    /// pool frame: none of these can be device-minted) is
    /// [`VmmError::InvalidEntry`], and a dormant not-present leaf is
    /// [`VmmError::NotMapped`] (not an authorized grant). When no leaf
    /// covers the address the DMA window registry is probed: a window
    /// covering the address answers with its identity page base and
    /// permissions. An address outside every grant fails closed with
    /// [`VmmError::NotMapped`] (design.md 4.5 no unauthorized DMA access).
    // CEP:ID: MEM-a83
    // CEP:WHAT: The typed fail-closed device translation query: the shared covering walk with the device-mint structural classification, then the window registry probe, then the NotMapped refusal.
    // CEP:WHY: design.md 4.5 no unauthorized DMA access is the ticket's integration contract, and the enforcement point is translate: the page-table leaf is the translation authority (the registry fills only walks that answer absent, and the map-time mutual exclusion makes the two sources unambiguous in minted state), while the device-mint structural checks make the "no page-table pool frame may appear as a translation target" and "user reads as device may access" rules total even for corrupted arenas.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns NonCanonical, the walk's structural refusals (ReservedFlags, InvalidEntry), InvalidEntry for a structurally non-device leaf (a coarse shift, a user-clear leaf, a pool-frame target: fail-closed classifiers of corrupted state, unreachable through this crate's minting API), NotMapped for a dormant leaf or an address outside every grant; never mutates.
    // CEP:ASSUMES: The walk is read-only; the leaf-first order means a crafted dual grant (a leaf plus an overlapping window) resolves to the leaf, the stricter translation source.
    // CEP:COST: O(index_count) walk plus O(windows) on the window-probe path.
    // CEP:EVIDENCE: cargo test -p civ-vmm translate matrix (MEM-c19); Kani harnesses proof_translate_fail_closed_outside_grants, proof_translate_covering_leaf_offset, and proof_revoked_window_fails_closed.
    // CEP:SECURITY: Read-only; the refusal set is exactly the no-unauthorized-access boundary, and no pool frame can be returned as a translation target.
    pub fn translate(&self, iova: u64) -> Result<(u64, DmaPermissions), VmmError> {
        if !is_canonical(iova) {
            return Err(VmmError::NonCanonical);
        }
        if let Some((table, slot, leaf_shift)) = self.space.walk_covering(iova)? {
            if leaf_shift != PT_SHIFT {
                // Device pages are 4 KiB only in this model; a coarse leaf
                // is structurally impossible in a device-minted space.
                return Err(VmmError::InvalidEntry);
            }
            let (pa, flags) = decode(self.space.arena.entry(table, slot))?;
            if !flags.user {
                // The user bit reads as "device may access"; a leaf without
                // it is not device-minted and is classified, not honored.
                return Err(VmmError::InvalidEntry);
            }
            if !flags.present {
                // A dormant encoding is not an authorized grant.
                return Err(VmmError::NotMapped);
            }
            if pa < self.space.arena.pool_limit() {
                // No page-table pool frame may appear as a translation
                // target, even for a corrupted entry.
                return Err(VmmError::InvalidEntry);
            }
            return Ok((
                pa,
                DmaPermissions {
                    read: flags.present,
                    write: flags.writable,
                },
            ));
        }
        match self.windows.find(iova) {
            Some(window) => Ok((iova & !OFFSET_MASK, window.permissions)),
            None => Err(VmmError::NotMapped),
        }
    }

    /// Reads the grant covering a device address, if any: the total,
    /// read-only companion of [`DeviceSpace::translate`].
    ///
    /// Mirrors [`AddressSpace::query`]'s total contract: a non-canonical
    /// address, an address outside every grant, or a structurally
    /// anomalous state answers `None`; a granted page or window answers
    /// `Some((physical page base, permissions))`. Callers that need the
    /// typed refusal use [`DeviceSpace::translate`].
    // CEP:ID: MEM-a84
    // CEP:WHAT: The total read-only device grant query (Option form) over the same translation path.
    // CEP:WHY: design.md 4.2's mapping interfaces include a total probe that never mutates and never errors, and the device surface needs the same shape so probing code can distinguish "absent" from "refused" at the type level without matching error variants.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over every u64 (answers None for non-canonical, ungranted, or structurally anomalous addresses).
    // CEP:ASSUMES: The typed classification lives in translate; this is the Option view of the same path.
    // CEP:COST: O(index_count) walk plus O(windows) on the window-probe path, read-only.
    // CEP:EVIDENCE: cargo test -p civ-vmm translate matrix (MEM-c19); Kani harness proof_translate_fail_closed_outside_grants.
    // CEP:SECURITY: Read-only; leaks only the covering grant's page base and permission bits.
    pub fn query_iova(&self, iova: u64) -> Option<(u64, DmaPermissions)> {
        self.translate(iova).ok()
    }

    /// Drains pending device invalidation events in FIFO order.
    // CEP:ID: MEM-a85
    // CEP:WHAT: Device-ring drain forwarding.
    // CEP:WHY: The device shootdown coordinator drains through the space that owns the ring, keeping the device queue single-owner exactly as the CPU drain does.
    // CEP:STATUS: complete
    // CEP:FAILURE: Forwards IotlbRing::drain_into's classification exactly (InvalidArgument when the buffer is smaller than the pending count, nothing drained).
    // CEP:ASSUMES: See IotlbRing::drain_into.
    // CEP:COST: O(pending).
    // CEP:EVIDENCE: cargo test -p civ-vmm device ring matrix (MEM-c21).
    pub fn drain_iotlb(&mut self, out: &mut [IotlbEvent]) -> Result<usize, VmmError> {
        self.iotlb.drain_into(out)
    }

    /// Read-only device-ring witness (pending count and generation).
    // CEP:ID: MEM-a86
    // CEP:WHAT: Device-ring accessor.
    // CEP:WHY: The exactly-one-event and generation invariants of the device surface are observable through the read-only witness.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Read-only.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm device ring matrix (MEM-c21).
    #[inline]
    pub fn iotlb(&self) -> &IotlbRing {
        &self.iotlb
    }

    /// Read-only arena witness (accounting and backing inspection).
    // CEP:ID: MEM-a87
    // CEP:WHAT: Arena accessor for the device space.
    // CEP:WHY: The arena accounting invariants and the transactionality byte-comparisons of the device surface are observable through the read-only witness, exactly as for CPU spaces.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Read-only.
    // CEP:COST: O(1) slice reference.
    // CEP:EVIDENCE: cargo test -p civ-vmm device mapping matrix (MEM-c18).
    #[inline]
    pub fn arena(&self) -> &PageTableArena<'_> {
        self.space.arena()
    }
}
