// CEP:FILE: source/kernel/civ-vmm/src/dma.rs
// CEP:WHAT: The DMA window grant and revocation model for the IOMMU second-level surface (ticket CEP-101): the device permission value type (read and write, with the refused write-only and empty combinations), the DMA window record (base, length, permissions) with its containment predicate, the fixed-capacity window registry with overlap and lookup probes, and the DeviceSpace window operations (map_dma_window with the whole fail-closed argument ladder and the read-only page-conflict scan, unmap_dma_window with the pre-mutation revocation event, and the window-count witness).
// CEP:WHY: design.md 5.4.1 (all device DMA mediated by an explicit mapping and ownership subsystem) and 5.4.2 (each mapping records its DMA address range, length, direction, and permission set) make the window an explicit bounded authority record rather than an implicit property of the page tables: the registry is the grant handle a driver must hold before a device transfer, the fail-closed validation ladder (whole-page length, aligned base, low-canonical and encodable and pool-clear identity range, read permission required) is what makes design.md 4.5's no-unauthorized-DMA-access obligation mechanical at grant time, and the pre-mutation revocation enqueue (mirroring the split and coalesce pre-swap discipline) makes revocation satisfy design.md 5.4.3's "unmapping does not complete until required IOMMU invalidations are complete".
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: map_dma_window returns typed VmmErrors for every refused grant (InvalidDmaPermission, InvalidArgument for a zero or not whole-page length, Unaligned, NonCanonical, InvalidAddress for an unrepresentable or unencodable extent, PaInPool, Overlap for a window or page-mapping conflict, DmaWindowTableFull) and mutates nothing on every error path; unmap_dma_window returns Unaligned, NonCanonical, DmaWindowAbsent, and IotlbFull (the revocation aborts before the registry mutation); no allocation, no I/O, no panic on any input.
// CEP:ASSUMES: The first increment implements identity windows: the grant maps the device address range [base, base+length) onto the physical range [base, base+length) with the given permissions, so the pool-exclusion, encodable-window, and low-canonical-half checks all fold onto the base itself; identity windows therefore occupy the low canonical half only (an upper-half device address has identity targets outside the 52-bit encodable window and is refused), and arbitrary IOVA-to-physical window remapping (a second base parameter) plus 2 MiB device pages are documented follow-ups of ticket CEP-101; a window with neither read nor write, or with write but not read, is refused because the x86-64 entry encoding has no write-only permission (a not-present entry is no access at all), so granting either would silently approximate a different permission than asked for; the registry is a fixed array of MAX_DMA_WINDOWS records because the crate is allocation-free.
// CEP:COST: map_dma_window is O(pages) read-only covering-walk probes (one per granted page, each O(index_count)) plus O(windows) overlap probes; unmap_dma_window is O(windows) for the exact-base lookup; window_count and the containment predicates are O(1) to O(windows); all operations allocation-free.
// CEP:EVIDENCE: unit tests in source/kernel/civ-vmm/tests/iommu/ (window matrix MEM-c20, translate matrix MEM-c19); Kani harnesses in src/proofs_iommu_window.rs and src/proofs_iommu.rs (MEM-b25, MEM-b30, MEM-b31, MEM-b34, registered UNVERIFIED pending the central run).
// CEP:SECURITY: The window registry is the device-side authority record (design.md 5.4.2, 5.4.3, threat model TM-2): every grant argument is untrusted input validated before the single registry mutation, a revoked window is removed only after its invalidation event is queued, and the pool-exclusion check keeps a window from naming page-table frames as device-accessible targets.

//! The DMA window grant and revocation model.

use crate::addr::{is_canonical, OFFSET_MASK, SIGN_BIT};
use crate::entry::{ADDRESS_MASK, TABLE_FRAME_BYTES};
use crate::error::VmmError;
use crate::iommu::DeviceSpace;
use crate::iotlb::IotlbEventKind;

/// Capacity of the per-device DMA window registry.
// CEP:WHAT: Window registry capacity constant.
// CEP:WHY: The bound is a target configuration value (standards Law 7): the registry is a fixed array because the crate is allocation-free, and 8 covers the model's per-device grant count before the typed fail-closed refusal; it is re-tunable when the kernel-core increment defines the real per-device mapping-object budget.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: A device holds at most 8 concurrent window grants in this model; a ninth is the typed DmaWindowTableFull refusal rather than growth.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm window matrix (MEM-c20).
pub const MAX_DMA_WINDOWS: usize = 8;

/// Exclusive upper bound of the low canonical half (the identity window
/// ceiling).
// CEP:WHAT: Low-half limit constant.
// CEP:WHY: An identity window's device addresses must all be 48-bit canonical (the IOVA-space canonicality rule) and its identity targets must all be encodable, and 2^47 is the binding constraint of the two; one named constant keeps the ceiling a fact of the address space rather than a literal at each check.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: SIGN_BIT (47) names the 48-bit canonical sign position.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm window matrix (MEM-c20).
const LOW_HALF_LIMIT: u64 = 1u64 << SIGN_BIT;

/// The permission set of one device grant: read and write.
///
/// Devices in this model have no execute permission (no instruction fetch
/// exists for a DMA master), so the type has no execute field at all: the
/// permission surface is structurally read and write only, which is the
/// fail-closed encoding of the ticket's "no execute bit for devices" rule.
// CEP:WHAT: The device permission value type.
// CEP:WHY: design.md 5.4.2 requires a mapping's permission set and direction (device-read, device-write, bidirectional) to be recorded; one value type with exactly the two grantable bits keeps the device permission surface total and unforgeable, instead of reusing the CPU MapFlags whose execute and structural bits have no device meaning.
// CEP:STATUS: complete
// CEP:FAILURE: none as a plain value type; the refused combinations are reported by validate.
// CEP:ASSUMES: Read and write are the complete device permission set (the user bit of the entry encoding, which reads as "device may access", is set by the mapping layer for every device-minted leaf, not caller-visible policy).
// CEP:COST: O(1) copy; no drop glue.
// CEP:EVIDENCE: cargo test -p civ-vmm window matrix (MEM-c20); Kani harness proof_window_grant_fail_closed.
// CEP:SECURITY: Fields are plain values; every minting path validates through validate.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct DmaPermissions {
    /// The device may read the granted pages (a not-present entry would
    /// grant no access at all, so this bit is the grant's presence).
    pub read: bool,
    /// The device may write the granted pages.
    pub write: bool,
}

impl DmaPermissions {
    /// Validates the permission combination for minting a device grant.
    ///
    /// Two combinations are refused: write without read (the x86-64 entry
    /// encoding has no write-only permission: a present page is always
    /// readable, so honoring a write-only request would silently widen it
    /// into read access, standards 66.6) and neither bit (a grant of
    /// nothing). The legal combinations are exactly read-only and
    /// read-write.
    // CEP:ID: MEM-a88
    // CEP:WHAT: The refused-combination predicate for device permission sets: write-only and empty grants are refused, read is required.
    // CEP:WHY: design.md 4.5 no unauthorized DMA access and the standards 66.6 silent-default rule require the set of mintable device permissions to be exactly the set the entry encoding can represent faithfully; documenting and enforcing the single requirement (read must be set) keeps the boundary mechanical and fail-closed.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns VmmError::InvalidDmaPermission when read is clear (which covers both the write-only and the empty combination); Ok otherwise; total.
    // CEP:ASSUMES: The entry encoding is the authority on representable permissions; read maps to the PRESENT bit and write to the WRITABLE bit of the shared codec.
    // CEP:COST: O(1): one bit test.
    // CEP:EVIDENCE: cargo test -p civ-vmm window matrix (MEM-c20); Kani harness proof_window_grant_fail_closed.
    // CEP:SECURITY: The only unrepresentable request cannot be minted; everything refused is named here.
    pub fn validate(&self) -> Result<(), VmmError> {
        if !self.read {
            return Err(VmmError::InvalidDmaPermission);
        }
        Ok(())
    }
}

/// One granted DMA window: a base, a length in bytes, and the permission
/// set the devices of this space hold over the range.
// CEP:WHAT: The DMA window record value type.
// CEP:WHY: design.md 5.4.2 requires each mapping to record its DMA address range, length, and permission set; one plain value type returned by revocation and stored by the registry keeps the grant record observable without exposing the registry itself.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain value type (a directly constructed record cannot enter a device space; only map_dma_window inserts, after full validation).
// CEP:ASSUMES: The record is minted only by map_dma_window's validation ladder; the length is a whole number of 4 KiB pages and the base is aligned, canonical, encodable, and pool-clear in minted state.
// CEP:COST: O(1) copy; no drop glue.
// CEP:EVIDENCE: cargo test -p civ-vmm window matrix (MEM-c20); Kani harness proof_dma_window_revocation_transactional.
// CEP:SECURITY: The record is the authority handle; possession of the value grants nothing once revoked (the registry, not the record, is the authority).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct DmaWindow {
    /// The first device address of the granted range (4 KiB aligned, low
    /// canonical half).
    pub base: u64,
    /// The length of the granted range in bytes (a whole number of 4 KiB
    /// pages, nonzero).
    pub length: u64,
    /// The permissions devices hold over the range.
    pub permissions: DmaPermissions,
}

impl DmaWindow {
    /// Reports whether one device address lies inside this window.
    ///
    /// The upper bound is computed with checked arithmetic, so the
    /// predicate is total and panic-free for every record value a caller
    /// can construct; an overflowing extent simply contains nothing.
    // CEP:ID: MEM-a89
    // CEP:WHAT: The containment predicate of one DMA window record, total over every record and address value.
    // CEP:WHY: The window registry's lookup, the map-time overlap refusals, and the translate-time window probe all need one definition of "this address is inside this grant"; a single total predicate keeps them from drifting (standards 23.6.1 no duplicated checks).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate over every u64 base, length, and address.
    // CEP:ASSUMES: For registry-inserted records the extent cannot overflow (map_dma_window validated it); a directly constructed overflowing record contains nothing, the fail-closed answer.
    // CEP:COST: O(1): one checked add and two comparisons.
    // CEP:EVIDENCE: cargo test -p civ-vmm window and translate matrices (MEM-c19, MEM-c20); Kani harness proof_revoked_window_fails_closed.
    // CEP:SECURITY: Containment is the grant's boundary; an address outside every window fails closed on translate.
    pub fn contains(&self, iova: u64) -> bool {
        match self.base.checked_add(self.length) {
            Some(end) => iova >= self.base && iova < end,
            None => false,
        }
    }
}

/// The fixed-capacity registry of a device space's granted windows.
// CEP:WHAT: The DMA window registry value type.
// CEP:WHY: design.md 5.4.1's explicit mapping subsystem needs the grant records collected per device address space; a fixed array keeps the registry allocation-free with a typed capacity refusal, and keeping it crate-private (observable through the DeviceSpace surface) keeps the registry's internal order an implementation detail.
// CEP:STATUS: complete
// CEP:FAILURE: insert returns VmmError::DmaWindowTableFull at capacity; the other operations are total.
// CEP:ASSUMES: The registry is owned by exactly one DeviceSpace; records are inserted only after the grant's full validation ladder.
// CEP:COST: O(1) insert; O(windows) probes and removal; O(1) count.
// CEP:EVIDENCE: cargo test -p civ-vmm window matrix (MEM-c20).
// CEP:SECURITY: The registry is the device-side authority (design.md 5.4.3): translate fails closed outside its records and the mapped leaves.
#[derive(Debug)]
pub(crate) struct DmaWindowTable {
    /// The granted windows in grant order, packed to the front.
    windows: [Option<DmaWindow>; MAX_DMA_WINDOWS],
    /// Number of granted windows.
    count: usize,
}

impl DmaWindowTable {
    /// An empty window registry.
    // CEP:WHAT: Registry constructor.
    // CEP:WHY: A named empty value makes the fresh-device-space contract mechanical.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: none.
    // CEP:COST: O(MAX_DMA_WINDOWS) initialization.
    // CEP:EVIDENCE: cargo test -p civ-vmm window matrix (MEM-c20).
    pub(crate) const fn new() -> Self {
        Self {
            windows: [None; MAX_DMA_WINDOWS],
            count: 0,
        }
    }

    /// Number of granted windows.
    // CEP:WHAT: Registry count accessor.
    // CEP:WHY: The revocation-transactionality and capacity properties are observable through the count.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Maintained by insert and remove.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm window matrix (MEM-c20).
    pub(crate) const fn count(&self) -> usize {
        self.count
    }

    /// Reports whether any granted window contains the address.
    // CEP:WHAT: Registry containment probe.
    // CEP:WHY: The map-under-window refusal and the unmap-granularity classification need one probe over all grants; a linear scan of at most MAX_DMA_WINDOWS records is bounded and allocation-free.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total probe.
    // CEP:ASSUMES: Records were inserted through the validation ladder.
    // CEP:COST: O(windows).
    // CEP:EVIDENCE: cargo test -p civ-vmm window matrix (MEM-c20).
    pub(crate) fn covers(&self, iova: u64) -> bool {
        for window in self.windows.iter().take(self.count).flatten() {
            if window.contains(iova) {
                return true;
            }
        }
        false
    }

    /// Finds the first granted window containing the address.
    // CEP:WHAT: Registry lookup probe.
    // CEP:WHY: The translate-time window probe needs the covering grant's permissions; a read-only reference leaks no mutation surface.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total probe returning None when no grant covers the address.
    // CEP:ASSUMES: Records were inserted through the validation ladder; in minted state at most one grant covers any address (the overlap refusal).
    // CEP:COST: O(windows).
    // CEP:EVIDENCE: cargo test -p civ-vmm translate matrix (MEM-c19).
    pub(crate) fn find(&self, iova: u64) -> Option<&DmaWindow> {
        self.windows
            .iter()
            .take(self.count)
            .flatten()
            .find(|window| window.contains(iova))
    }

    /// Reports whether any granted window intersects [base, end).
    // CEP:WHAT: Registry interval-overlap probe.
    // CEP:WHY: The window-over-window grant refusal needs an interval test, not containment: two ranges overlap exactly when one's base is inside the other's extent; the half-open [base, end) convention makes adjacency (a base exactly at an existing end) a non-overlap.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total probe.
    // CEP:ASSUMES: The caller computed the interval's end with checked arithmetic; records were inserted through the validation ladder.
    // CEP:COST: O(windows).
    // CEP:EVIDENCE: cargo test -p civ-vmm window matrix (MEM-c20); Kani harness proof_window_grant_overlap_refused.
    pub(crate) fn overlaps(&self, base: u64, end: u64) -> bool {
        for window in self.windows.iter().take(self.count).flatten() {
            match window.base.checked_add(window.length) {
                Some(window_end) => {
                    if base < window_end && window.base < end {
                        return true;
                    }
                }
                None => continue,
            }
        }
        false
    }

    /// Finds the registry index of the window granted at exactly this base.
    // CEP:WHAT: Exact-base registry lookup.
    // CEP:WHY: Revocation names a grant by its handle, the base (design.md 5.4.2 mapping handle); an exact-base match refuses the ambiguity of range matching, so revoking a base inside a window without matching it is the typed DmaWindowAbsent refusal.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total probe returning None when no grant's base equals the argument.
    // CEP:ASSUMES: Bases are unique in minted state (the overlap refusal prevents two windows at one base).
    // CEP:COST: O(windows).
    // CEP:EVIDENCE: cargo test -p civ-vmm window matrix (MEM-c20).
    pub(crate) fn index_of(&self, base: u64) -> Option<usize> {
        for (slot, window) in self.windows.iter().take(self.count).enumerate() {
            if let Some(window) = window {
                if window.base == base {
                    return Some(slot);
                }
            }
        }
        None
    }

    /// Inserts one validated window at the grant-order tail.
    // CEP:WHAT: Registry insertion with the typed capacity refusal.
    // CEP:WHY: The registry is the only mutation of a successful grant, so its one failure mode (capacity) is the only way a fully validated grant can still abort, and it mutates nothing on that path (transactionality by construction).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns VmmError::DmaWindowTableFull when the registry already holds MAX_DMA_WINDOWS windows; unchanged on that path.
    // CEP:ASSUMES: The caller validated the window completely (the registry performs no validation of its own).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm window matrix (MEM-c20).
    pub(crate) fn insert(&mut self, window: DmaWindow) -> Result<(), VmmError> {
        if self.count == MAX_DMA_WINDOWS {
            return Err(VmmError::DmaWindowTableFull);
        }
        self.windows[self.count] = Some(window);
        self.count += 1;
        Ok(())
    }

    /// Removes the window at one registry index, compacting grant order.
    // CEP:WHAT: Registry removal with order-preserving compaction.
    // CEP:WHY: Revocation must remove exactly the named grant and keep the remaining grants in their order (the registry's observable order is grant order, which keeps the linear probes deterministic); compaction is O(windows) with no holes left behind.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; the index came from index_of on the same registry state.
    // CEP:ASSUMES: The index is below the registry count (enforced by index_of's contract).
    // CEP:COST: O(windows).
    // CEP:EVIDENCE: cargo test -p civ-vmm window matrix (MEM-c20).
    pub(crate) fn remove(&mut self, index: usize) -> DmaWindow {
        let removed = match self.windows[index] {
            Some(window) => window,
            None => DmaWindow {
                base: 0,
                length: 0,
                permissions: DmaPermissions {
                    read: false,
                    write: false,
                },
            },
        };
        for slot in index..self.count {
            let next = if slot + 1 < MAX_DMA_WINDOWS {
                self.windows[slot + 1]
            } else {
                None
            };
            self.windows[slot] = next;
        }
        self.count -= 1;
        removed
    }
}

impl<'a> DeviceSpace<'a> {
    /// Grants one DMA window: the identity device-to-physical range
    /// [base, base + length) with the given permissions.
    ///
    /// Every argument is validated fail-closed before the single registry
    /// mutation: the permission combination must be representable
    /// (read required), the length must be nonzero and a whole number of
    /// 4 KiB pages, the base must be 4 KiB aligned and 48-bit canonical,
    /// the extent must be representable (base plus length must not
    /// overflow) and encodable, the whole window must stay inside the low
    /// canonical half, the base must clear the page-table pool (an
    /// identity window whose target range covers table frames would alias
    /// control structures), no existing window may overlap the range, and
    /// no page-table mapping may occupy any page of the range (a read-only
    /// covering-walk probe per page). A full registry is the typed
    /// [`VmmError::DmaWindowTableFull`] refusal. Grants queue no
    /// invalidation event: a new grant makes no previously cached device
    /// translation stale.
    // CEP:ID: MEM-a90
    // CEP:WHAT: Grants one identity DMA window transactionally: the full fail-closed argument ladder, the read-only window-overlap and per-page mapping-conflict scans, then the single registry insertion.
    // CEP:WHY: design.md 4.5 no unauthorized DMA access (the window is an explicit bounded authority grant, so every untrusted argument is classified before any state changes) and design.md 5.4.1 (drivers must not create arbitrary physical-memory access; the registry is the mediated grant); the read-only whole-range conflict scan before the insertion is the window analogue of the split engine's pre-validation, making the grant atomic by construction.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidDmaPermission, InvalidArgument (zero or not whole-page length), Unaligned, NonCanonical, InvalidAddress (an unrepresentable extent or an unencodable base), PaInPool, Overlap (an existing window or a page-table mapping in the range), or DmaWindowTableFull; state is unchanged on every error path (the registry is the only mutation and it happens last).
    // CEP:ASSUMES: Identity windows (documented in the file header); the per-page covering-walk probe is read-only and classifies structural corruption in the range with the walk's typed errors (fail closed).
    // CEP:COST: O(pages) covering-walk probes plus O(windows) overlap probes plus O(1) insertion; the walk count is length / 4096.
    // CEP:EVIDENCE: cargo test -p civ-vmm window matrix (MEM-c20); Kani harnesses proof_window_grant_fail_closed and proof_window_grant_overlap_refused.
    // CEP:SECURITY: The pool-exclusion and conflict refusals are the unauthorized-grant guards; no window can hide a page mapping or alias a page-table frame.
    pub fn map_dma_window(
        &mut self,
        base: u64,
        length: u64,
        permissions: DmaPermissions,
    ) -> Result<(), VmmError> {
        permissions.validate()?;
        if length == 0 || !length.is_multiple_of(TABLE_FRAME_BYTES) {
            return Err(VmmError::InvalidArgument);
        }
        if (base & OFFSET_MASK) != 0 {
            return Err(VmmError::Unaligned);
        }
        if !is_canonical(base) {
            return Err(VmmError::NonCanonical);
        }
        let end = match base.checked_add(length) {
            Some(end) => end,
            None => return Err(VmmError::InvalidAddress),
        };
        if (base & !ADDRESS_MASK) != 0 {
            // An upper-half identity base has targets outside the encodable
            // physical window.
            return Err(VmmError::InvalidAddress);
        }
        if end > LOW_HALF_LIMIT {
            // The grant's last page must stay inside the low canonical half
            // (an identity window cannot live in the upper half).
            return Err(VmmError::NonCanonical);
        }
        if base < self.space.arena.pool_limit() {
            return Err(VmmError::PaInPool);
        }
        if self.windows.overlaps(base, end) {
            return Err(VmmError::Overlap);
        }
        let page_count = length / TABLE_FRAME_BYTES;
        for index in 0..page_count {
            // The checked arithmetic is a fail-closed detector: the extent
            // validation above already bounds base plus offset below the
            // low canonical limit, so these arms are unreachable for a
            // validated grant and exist to keep the loop total.
            let offset = match index.checked_mul(TABLE_FRAME_BYTES) {
                Some(offset) => offset,
                None => return Err(VmmError::InvalidAddress),
            };
            let iova = match base.checked_add(offset) {
                Some(iova) => iova,
                None => return Err(VmmError::InvalidAddress),
            };
            if self.space.walk_covering(iova)?.is_some() {
                return Err(VmmError::Overlap);
            }
        }
        self.windows.insert(DmaWindow {
            base,
            length,
            permissions,
        })
    }

    /// Revokes the DMA window granted at exactly this base and returns the
    /// revoked grant record.
    ///
    /// The base must be 4 KiB aligned and canonical; a base no window was
    /// granted at (including a base inside a window without matching its
    /// base, or a window already revoked) is the typed
    /// [`VmmError::DmaWindowAbsent`] refusal. Exactly one
    /// `DmaWindowRevoked` invalidation event is queued for the base
    /// before the registry is mutated; a full device ring aborts with
    /// [`VmmError::IotlbFull`] and the window stays granted (fail-closed:
    /// a grant whose revocation event cannot be queued must not silently
    /// lose its authority record). The removed record is returned for
    /// caller bookkeeping; possessing it grants nothing.
    // CEP:ID: MEM-a91
    // CEP:WHAT: Revokes one DMA window transactionally: exact-base lookup, one pre-mutation DmaWindowRevoked enqueue, then the registry removal returning the revoked record.
    // CEP:WHY: design.md 5.4.3 (a revoked mapping cannot be reused for a new transfer; unmapping does not complete until required IOMMU invalidations are complete) and design.md 4.5 no stale mapping after required invalidation; the enqueue-before-mutation order mirrors the split and coalesce pre-swap discipline, so a full ring is a transactional abort rather than a revoked grant without its invalidation.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns Unaligned, NonCanonical, DmaWindowAbsent (no grant at this base), or IotlbFull (the ring refused the revocation event; the window stays granted, the registry is unchanged, and nothing was enqueued on the abort path); state is unchanged on every error path.
    // CEP:ASSUMES: The revocation handle is the window's base (the grant-order record is not addressable through the public surface).
    // CEP:COST: O(windows) exact-base lookup plus O(1) enqueue and O(windows) removal.
    // CEP:EVIDENCE: cargo test -p civ-vmm window matrix (MEM-c20); Kani harnesses proof_dma_window_revocation_transactional and proof_revoked_window_fails_closed.
    // CEP:SECURITY: The pre-mutation enqueue is the fail-closed invalidation ordering; a revoked grant cannot be reused because the record leaves the registry before the event is drained.
    pub fn unmap_dma_window(&mut self, base: u64) -> Result<DmaWindow, VmmError> {
        if (base & OFFSET_MASK) != 0 {
            return Err(VmmError::Unaligned);
        }
        if !is_canonical(base) {
            return Err(VmmError::NonCanonical);
        }
        let index = match self.windows.index_of(base) {
            Some(index) => index,
            None => return Err(VmmError::DmaWindowAbsent),
        };
        self.iotlb.enqueue(base, IotlbEventKind::DmaWindowRevoked)?;
        Ok(self.windows.remove(index))
    }

    /// Number of DMA windows currently granted.
    // CEP:ID: MEM-a92
    // CEP:WHAT: Registry-count accessor for the device space.
    // CEP:WHY: The revocation-transactionality and capacity-boundary properties (grant at N minus one, N, N plus one) are observable through this count without exposing the registry.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Maintained by the grant and revoke paths.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm window matrix (MEM-c20).
    // CEP:SECURITY: The count leaks only how many grants exist, not their extents.
    pub fn window_count(&self) -> usize {
        self.windows.count()
    }
}
