// CEP:FILE: source/kernel/civ-heap/src/slab.rs
// CEP:WHAT: The slab allocator state machine: O(1) LIFO allocation and validated free over a caller-provided byte backing store with the intrusive free list threaded through the free slots' own bytes, a caller-provided per-slot metadata slice carrying generation and occupancy, generational slot handles that make stale and forged handles fail closed, zero-on-alloc and poison-on-free security modes, object constructor and destructor hooks, and accounting with an independent popcount witness.
// CEP:WHY: design.md 4.3 requires a slab allocator with allocation metadata, lifetime validation, and memory statistics; design.md 4.5 requires no double free and no use-after-free; the intrusive LIFO free list (the civ-capability SlotEntry::next_free pattern moved into the object bytes) makes alloc and free O(1), and the generation-stamped handle makes every free and access validate the full slot state at one checked boundary.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Every operation returns a typed error (HeapError) instead of panicking; failed operations leave allocator control state unchanged; allocation state (free list, metadata, counters) is mutated only after every validation passes.
// CEP:ASSUMES: The caller owns the backing store and the metadata slice exclusively for the slab's lifetime; enforced by the mutable borrows. Generation counters are u32 and advance only on free; a slot freed 2^32 times wraps its generation, so a pre-wrap handle can alias the slot (residual risk recorded in security/threat_model.md TM-3, mirroring the capability table's documented wrap). The free-list link occupies bytes 0..8 of each free slot; slots are at least 8 bytes (SlabConfig), so the link always fits exactly or with slack.
// CEP:COST: alloc and free are O(1) (one link read or write, at most one object-length fill, constant metadata updates); construction is O(capacity) for the one-time free-list build; live_popcount is O(capacity); all operations allocation-free.
// CEP:EVIDENCE: unit tests in source/kernel/civ-heap/tests/heap_tests.rs; Kani harnesses MEM-b07..MEM-b10 in src/proofs.rs; registry entries MEM-a42..MEM-a46, MEM-a51..MEM-a55.
// CEP:SECURITY: Handles are untrusted u64 values (threat model TM-3); free and slot_mut validate index range, occupancy, and generation before any access, so double free, use-after-free, and forged handles fail closed with typed errors and no state mutation.

//! Slab allocator over caller-provided memory.

use crate::bytes::SlotBytes;
use crate::config::SlabConfig;
use crate::error::HeapError;

/// Fill pattern written into freed slots when poison-on-free is enabled.
///
/// Poisoning is a debug contract: it surfaces use-after-free writes as
/// 0xAA patterns during bring-up and testing. It is not a security
/// guarantee; the pattern is public and attackers can reproduce it.
pub const POISON_BYTE: u8 = 0xAA;

/// Sentinel stored in a free slot's link field when no next free slot
/// exists.
const FREE_LINK_END: u64 = u64::MAX;

/// Offset of the intrusive free-list link inside a free slot's bytes.
/// Crate-visible for the proof-module free-list walkers.
pub(crate) const FREE_LINK_OFFSET: usize = 0;

/// Bit position of the generation inside a slot handle's raw encoding.
const SLOT_HANDLE_SHIFT: u32 = 32;

/// Per-slot allocation metadata: generation and occupancy.
///
/// Stored in the caller-provided metadata slice, one entry per slot.
/// The intrusive free-list link is deliberately not stored here; it
/// lives inside the free slot's own bytes (the pattern studied in
/// civ-capability's `SlotEntry::next_free`, moved into the object
/// backing so the metadata slice stays plain allocation metadata).
// CEP:WHAT: One slot's allocation metadata: generation counter and occupancy flag.
// CEP:WHY: design.md 4.3 requires allocation metadata; generation plus occupancy is exactly the state needed to refuse double frees and stale handles while private fields prevent forgery of either.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: Generation semantics (advance on free, reset at construction) are enforced exclusively by Slab; enforced by private fields.
// CEP:COST: O(1) per field access; Copy type with no drop glue.
// CEP:EVIDENCE: unit tests in source/kernel/civ-heap/tests/heap_tests.rs; Kani harness MEM-b09.
// CEP:SECURITY: Slot metadata is the stored lifetime state; private fields prevent occupancy or generation forgery outside the slab.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct SlotMeta {
    pub(crate) generation: u32,
    pub(crate) allocated: bool,
}

impl SlotMeta {
    /// The unallocated slot value.
    // CEP:WHAT: Constructs the empty, unallocated slot metadata value.
    // CEP:WHY: Caller-provided metadata memory must never surface as live allocation state; a single named empty value makes the initialization contract mechanical.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Generation zero is the fresh-slab generation; handles issued before any free of the slot carry it.
    // CEP:COST: O(1); constant fold.
    // CEP:EVIDENCE: unit test test_exhaustion_exactness_and_lifo_reuse; Kani harness MEM-b11.
    #[inline]
    pub const fn empty() -> Self {
        Self {
            generation: 0,
            allocated: false,
        }
    }

    /// The unallocated slot metadata for the generation after `generation`.
    // CEP:WHAT: Constructs the freed slot metadata value with the advanced generation.
    // CEP:WHY: The release path (free, finalize, and rollback) advances a slot's generation exactly when it stops being live; one constructor keeps the epoch semantics defined in one place.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function (wrapping advance is the documented 2^32 residual).
    // CEP:ASSUMES: The caller passes the slot's current generation.
    // CEP:COST: O(1); one wrapping increment.
    // CEP:EVIDENCE: unit test test_free_refuses_forged_and_stale_handles; Kani harness MEM-b09.
    #[inline]
    const fn freed(generation: u32) -> Self {
        Self {
            generation: generation.wrapping_add(1),
            allocated: false,
        }
    }

    /// Generation of the slot's current epoch.
    // CEP:WHAT: Returns the slot's generation counter.
    // CEP:WHY: External tests and the state witness need the generation to pin stale-handle classification and rollback semantics.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The value is maintained by the slab.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_free_refuses_forged_and_stale_handles.
    #[inline]
    pub const fn generation(&self) -> u32 {
        self.generation
    }

    /// Occupancy of the slot.
    // CEP:WHAT: Returns whether the slot is currently allocated.
    // CEP:WHY: The independent accounting witness and external tests need occupancy without trusting the live counter.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The value is maintained by the slab.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_stats_invariant_lcg_interleavings.
    #[inline]
    pub const fn is_allocated(&self) -> bool {
        self.allocated
    }
}

/// An opaque slot handle: slot index in the low 32 bits, generation in the
/// high 32 bits.
///
/// Holders treat this as an opaque u64; any value can be presented to
/// [`Slab::free`] and [`Slab::slot_mut`], which fail closed unless the
/// slot index is in range, the slot is live, and the generation matches
/// (threat model TM-3). The generation advances each time a slot is
/// freed, so a handle from a previous epoch of the same slot is refused
/// (ABA prevention; the 2^32 wrap residual is documented in the crate
/// invariants).
// CEP:WHAT: The opaque slot token packing a slot index and a generation into one u64.
// CEP:WHY: A register-sized opaque token keeps the allocation reference cheap while the generation component makes stale references fail closed at validation time.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: The encoding is validated only at resolution time; the type itself accepts any packed value by design (TM-3 adversary model).
// CEP:COST: O(1) pack/unpack; Copy type with no drop glue.
// CEP:EVIDENCE: unit tests in source/kernel/civ-heap/tests/heap_tests.rs; Kani harness MEM-b09.
// CEP:SECURITY: The token carries allocation lifetime authority; it leaks no slab internals beyond what a successful validation returns.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct SlotHandle(u64);

impl SlotHandle {
    /// Packs a slot index and generation into a handle.
    // CEP:WHAT: Packs a slot index and generation into the opaque handle encoding.
    // CEP:WHY: One u64 handle keeps the slot reference register-sized; packing is the only place the encoding is defined, so forging requires the full u64 (threat model TM-3).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function over index and generation pairs.
    // CEP:ASSUMES: The slot index fits u32; enforced by SlabConfig's capacity ceiling.
    // CEP:COST: O(1); one shift and one OR.
    // CEP:EVIDENCE: unit test test_free_refuses_forged_and_stale_handles (encoding round trip on live and forged values).
    // CEP:ID: MEM-a55
    #[inline]
    pub const fn pack(slot_index: u32, generation: u32) -> Self {
        Self(((generation as u64) << SLOT_HANDLE_SHIFT) | slot_index as u64)
    }

    /// Slot index component of the handle.
    // CEP:WHAT: Extracts the slot index from the handle encoding.
    // CEP:WHY: Validation's bounds check needs the index; extraction here keeps the encoding defined in one place.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one narrowing move.
    // CEP:EVIDENCE: unit tests in source/kernel/civ-heap/tests/heap_tests.rs.
    #[inline]
    pub const fn slot_index(self) -> u32 {
        self.0 as u32
    }

    /// Generation component of the handle.
    // CEP:WHAT: Extracts the generation from the handle encoding.
    // CEP:WHY: Validation's staleness check compares this against the slot's live generation.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one shift.
    // CEP:EVIDENCE: unit test test_free_refuses_forged_and_stale_handles.
    #[inline]
    pub const fn generation(self) -> u32 {
        (self.0 >> SLOT_HANDLE_SHIFT) as u32
    }

    /// The raw handle value.
    // CEP:WHAT: Returns the raw u64 handle value.
    // CEP:WHY: Handles cross subsystem boundaries as raw values; explicit conversion marks that boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit tests in source/kernel/civ-heap/tests/heap_tests.rs.
    #[inline]
    pub const fn as_raw(self) -> u64 {
        self.0
    }

    /// Rebuilds a handle from a raw u64; every u64 is a legal encoding.
    // CEP:WHAT: Rebuilds a handle from a raw, untrusted u64 value.
    // CEP:WHY: Handles cross subsystem boundaries as raw values; one explicit unpacking constructor keeps the encoding defined in one place while free and slot_mut validate every component.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function by design.
    // CEP:ASSUMES: The raw value is untrusted; no assumption is made about its provenance; validation happens at resolution.
    // CEP:COST: O(1); single register move.
    // CEP:EVIDENCE: unit test test_free_refuses_forged_and_stale_handles; Kani harness MEM-b09 (full u64 handle space).
    // CEP:ID: MEM-a54
    #[inline]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }
}

/// Object constructor hook: initializes one freshly allocated slot's bytes.
///
/// The hook runs after the zero-on-alloc clearing (when enabled); if it
/// returns an error, the slab rolls the allocation back through the proven
/// free path and the hook's error value is returned unchanged.
pub type SlotInitFn = fn(&mut [u8]) -> Result<(), HeapError>;

/// Object destructor hook: finalizes one slot's bytes before the free path
/// runs (poisoning, link write, generation advance).
pub type SlotFinalizeFn = fn(&mut [u8]);

/// A fixed-capacity slab over a caller-provided backing store and metadata
/// slice.
// CEP:WHAT: The slab allocator state machine over caller-provided object bytes and slot metadata.
// CEP:WHY: Centralizing allocation, validation, and reclamation in one checked state machine makes the kernel-heap boundary single-gated and provable (design.md 4.3, 4.5).
// CEP:STATUS: complete
// CEP:FAILURE: Every operation returns a typed error instead of panicking; failed operations leave control state unchanged.
// CEP:ASSUMES: Single-owner access; the backing store length equals object_size * capacity and the metadata length equals capacity, validated at construction and invariant thereafter.
// CEP:COST: alloc/free O(1); construction O(capacity); live_popcount O(capacity); allocation-free.
// CEP:EVIDENCE: unit tests in tests/heap_tests.rs; Kani harnesses in src/proofs.rs; registry entries MEM-a42..MEM-a46, MEM-a51..MEM-a53.
// CEP:SECURITY: The kernel heap allocation boundary (design.md 4.3, 4.5); handles are untrusted and every mutation is validated first.
#[derive(Debug)]
pub struct Slab<'a> {
    // Crate-visible for the Kani state witnesses (MEM-b07..MEM-b10).
    pub(crate) backing: &'a mut [u8],
    pub(crate) meta: &'a mut [SlotMeta],
    pub(crate) object_size: usize,
    pub(crate) zero_on_alloc: bool,
    pub(crate) poison_on_free: bool,
    // Head of the intrusive LIFO free list threaded through the free
    // slots' first eight bytes; None exactly when no slot is free.
    pub(crate) free_head: Option<u32>,
    pub(crate) live: u64,
}

impl<'a> Slab<'a> {
    /// Validates the configuration, backing, and metadata, then builds the
    /// intrusive free list.
    ///
    /// Rejections (all before any write): any [`SlabConfig`] violation
    /// ([`HeapError::InvalidArgument`]); a required backing length that
    /// exceeds the usize domain ([`HeapError::Overflow`]); a backing
    /// length other than exactly `object_size * capacity` or a metadata
    /// length other than exactly `capacity` ([`HeapError::BackingMismatch`]).
    /// On success every slot is on the free list, every metadata entry is
    /// [`SlotMeta::empty`], and slots are handed out in ascending index
    /// order until the first free.
    // CEP:WHAT: Constructs a slab over caller-provided backing bytes and metadata, validating every length exactly and building the intrusive free list.
    // CEP:WHY: All structural validation happens once here so later operations rely on a proven-valid state; the exact-length rule (not "at least") prevents silent trailing slack from aliasing into slot arithmetic later.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns the typed errors listed in the contract; validation performs no writes; no panic on any input, including overflow-shaped lengths (the required length is computed with checked u64 widening, so absurd configurations classify as Overflow or BackingMismatch, never as a wrapped slice length).
    // CEP:ASSUMES: The caller owns both slices exclusively; enforced by the mutable borrows. The Overflow arm is unreachable on 64-bit hosts within the configuration ceilings (capacity <= u32::MAX, object_size <= 512); it is retained defense for narrower usize hosts (standards 23.7).
    // CEP:COST: O(1) validation plus one O(capacity) free-list build; each slot receives one eight-byte link write and one metadata write.
    // CEP:EVIDENCE: unit test test_config_validation_matrix; Kani harness MEM-b11.
    // CEP:SECURITY: Backing and metadata contents are untrusted (threat model TM-1/TM-2); every metadata entry is overwritten at construction, so caller memory never surfaces as live allocation state.
    // CEP:ID: MEM-a42
    pub fn new(
        config: &SlabConfig,
        backing: &'a mut [u8],
        meta: &'a mut [SlotMeta],
    ) -> Result<Self, HeapError> {
        match config.check() {
            Ok(()) => {}
            Err(err) => return Err(err),
        }
        let object_size = config.object_size();
        let capacity = config.capacity();
        let required = match (object_size as u64).checked_mul(capacity as u64) {
            Some(required) => required,
            None => return Err(HeapError::Overflow),
        };
        let required_len = match usize::try_from(required) {
            Ok(required_len) => required_len,
            Err(_) => return Err(HeapError::Overflow),
        };
        if backing.len() != required_len {
            return Err(HeapError::BackingMismatch);
        }
        if meta.len() != capacity {
            return Err(HeapError::BackingMismatch);
        }
        let mut slab = Slab {
            backing,
            meta,
            object_size,
            zero_on_alloc: config.zero_on_alloc(),
            poison_on_free: config.poison_on_free(),
            free_head: None,
            live: 0,
        };
        let mut index: usize = 0;
        while index < capacity {
            let link = if index + 1 == capacity {
                FREE_LINK_END
            } else {
                (index + 1) as u64
            };
            let (start, end) = slab.slot_bounds(index as u32)?;
            SlotBytes::new(&mut slab.backing[start..end]).write_u64_le(FREE_LINK_OFFSET, link)?;
            slab.meta[index] = SlotMeta::empty();
            index += 1;
        }
        slab.free_head = Some(0);
        Ok(slab)
    }

    /// Allocates one slot and returns its handle.
    ///
    /// The slot is popped from the head of the intrusive LIFO free list;
    /// with zero-on-alloc enabled, every byte of the slot is cleared
    /// before the handle is returned. Errors: [`HeapError::Exhausted`]
    /// when no slot is free.
    // CEP:WHAT: Pops the free-list head and returns a generation-stamped handle to the caller.
    // CEP:WHY: design.md 4.3 slab allocation; the intrusive link (stored in the free slot's own bytes, the civ-capability next_free pattern) makes the pop O(1) with no scan and no allocation.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns Exhausted when the list is empty; state is unchanged on every error path (the link and bounds validations run before any mutation).
    // CEP:ASSUMES: Every free slot's bytes 0..8 hold this slab's own link encoding; enforced by construction, by the free path rewriting the link on every push, and by Kani harness MEM-b10 walking the list. The link-domain defensive checks are therefore retained defense (standards 23.7), not reachable input paths.
    // CEP:COST: O(1); one link read, one link-domain check, one metadata write, one counter update, and at most one object-length zero fill.
    // CEP:EVIDENCE: unit test test_exhaustion_exactness_and_lifo_reuse; Kani harnesses MEM-b07 and MEM-b08.
    // CEP:SECURITY: With zero-on-alloc enabled the caller never observes prior slot contents (design.md 1.3 zero-on-allocation). Without it, the residual is explicit: bytes 8..object_size surface the backing store's prior contents, and bytes 0..8 surface the slab's own link value (a slot index) written while the slot was free; that bounded internal-state disclosure is the documented price of the off mode (threat model TM-3 residual, pinned by test_zero_poison_and_hook_semantics).
    // CEP:ID: MEM-a43
    pub fn alloc(&mut self) -> Result<SlotHandle, HeapError> {
        let index = match self.free_head {
            Some(index) => index,
            None => return Err(HeapError::Exhausted),
        };
        let (start, end) = self.slot_bounds(index)?;
        let link = SlotBytes::new(&mut self.backing[start..end]).read_u64_le(FREE_LINK_OFFSET)?;
        let next_head = self.link_target(link)?;
        self.free_head = next_head;
        let meta_entry = &mut self.meta[index as usize];
        meta_entry.allocated = true;
        self.live += 1;
        if self.zero_on_alloc {
            SlotBytes::new(&mut self.backing[start..end]).fill(0);
        }
        Ok(SlotHandle::pack(
            index,
            self.meta[index as usize].generation,
        ))
    }

    /// Allocates a slot, runs the constructor hook, and rolls the
    /// allocation back if the hook fails.
    ///
    /// The hook sees the slot bytes after the zero-on-alloc clearing (when
    /// enabled). On hook failure the slab releases the slot through the
    /// proven free path: allocator control state (free list, occupancy,
    /// counters) is exactly restored, the slot's generation advances so no
    /// handle for the rolled-back epoch can ever validate, and the slot
    /// bytes retain the hook's partial writes (cleared at the slot's next
    /// allocation when zero-on-alloc is enabled; otherwise they surface as
    /// caller-provided memory, the documented residual). The hook's error
    /// value is returned unchanged.
    // CEP:WHAT: Runs the object constructor hook on a freshly allocated slot with transactional rollback.
    // CEP:WHY: design.md 4.3 object constructors; modeling the hook as a function pointer keeps the indirection explicit and bounded (one indirect call per allocation) while rollback reuses the proven free path instead of a second state machine.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns Exhausted exactly as alloc; on hook failure returns the hook's error value after rollback. Rollback restores free_head, occupancy, and the live counter; slot bytes and the generation counter are not restored (documented in the contract above).
    // CEP:ASSUMES: The hook is caller-supplied code trusted to be panic-free and allocation-free (kernel contract); the slab makes no assumption about what the hook writes.
    // CEP:COST: O(1) plus the hook's own cost; one indirect call (standards Law 1: the only hidden cost here, documented per this block).
    // CEP:EVIDENCE: unit test test_zero_poison_and_hook_semantics (rollback transactionality).
    // CEP:SECURITY: A failed constructor cannot leak a live handle: the generation advance guarantees no handle for the rolled-back epoch validates.
    // CEP:ID: MEM-a45
    pub fn alloc_with_init(&mut self, init: SlotInitFn) -> Result<SlotHandle, HeapError> {
        let handle = self.alloc()?;
        let (start, end) = self.slot_bounds(handle.slot_index())?;
        match init(&mut self.backing[start..end]) {
            Ok(()) => Ok(handle),
            Err(init_error) => {
                let index = handle.slot_index();
                self.release_slot(index)?;
                Err(init_error)
            }
        }
    }

    /// Frees the slot named by a handle after full validation.
    ///
    /// Validation order (all before any mutation): index range
    /// ([`HeapError::InvalidSlot`]), occupancy ([`HeapError::SlotNotLive`]
    /// for double frees and never-allocated slots), generation
    /// ([`HeapError::StaleHandle`]). On success the slot is pushed onto
    /// the free-list head, its generation advances, and, with
    /// poison-on-free enabled, its bytes are filled with
    /// [`POISON_BYTE`] before the link write (bytes 0..8 hold the link
    /// afterward; bytes 8..object_size hold the pattern).
    // CEP:WHAT: Validates a handle and returns its slot to the free list with a generation advance.
    // CEP:WHY: design.md 4.5 no-double-free and no-use-after-free; the three-stage validation with a generation advance makes both the double free and the stale handle fail closed while the ABA wrap residual stays documented.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidSlot, SlotNotLive, or StaleHandle per the validation order; state is bit-for-bit unchanged on every error path.
    // CEP:ASSUMES: The handle is an untrusted u64; no assumption is made about its provenance. Generation wrap after 2^32 frees of one slot can alias a pre-wrap handle (residual, threat model TM-3).
    // CEP:COST: O(1); three checks, at most one object-length poison fill, one link write, one metadata update, one counter update.
    // CEP:EVIDENCE: unit test test_free_refuses_forged_and_stale_handles; Kani harnesses MEM-b07, MEM-b09.
    // CEP:SECURITY: Free is the kernel-heap reclamation boundary; refusing non-live and stale handles is the mandatory double-free discharge (design.md 21).
    // CEP:ID: MEM-a44
    pub fn free(&mut self, handle: SlotHandle) -> Result<(), HeapError> {
        let index = self.validate_live(handle)?;
        self.release_slot(index)
    }

    /// Frees the slot named by a handle after validation, running the
    /// destructor hook first.
    ///
    /// The hook sees the slot's live bytes (before poisoning, link write,
    /// and generation advance). Passing `None` runs no hook; this is the
    /// exact behavior of [`Slab::free`]. Validation and error semantics
    /// are identical to [`Slab::free`].
    // CEP:WHAT: Runs the object destructor hook on a validated live slot before the free path.
    // CEP:WHY: design.md 4.3 object destructors; the hook runs after validation (a non-live slot never reaches destructor code) and before reclamation so finalization observes the object's final state.
    // CEP:STATUS: complete
    // CEP:FAILURE: Identical classification to free; the hook itself cannot fail (returns unit) and state is unchanged on every validation error.
    // CEP:ASSUMES: The hook is caller-supplied code trusted to be panic-free and allocation-free (kernel contract).
    // CEP:COST: O(1) plus the hook's own cost; one indirect call (standards Law 1: documented here).
    // CEP:EVIDENCE: unit test test_zero_poison_and_hook_semantics (hook ordering relative to poison).
    // CEP:SECURITY: Finalization never runs on a stale or forged handle; validation precedes the hook.
    // CEP:ID: MEM-a46
    pub fn free_with_finalize(
        &mut self,
        handle: SlotHandle,
        finalize: Option<SlotFinalizeFn>,
    ) -> Result<(), HeapError> {
        let index = self.validate_live(handle)?;
        let (start, end) = self.slot_bounds(index)?;
        if let Some(hook) = finalize {
            hook(&mut self.backing[start..end]);
        }
        self.release_slot(index)
    }

    /// Validates a handle and returns the slot's byte range for exclusive
    /// access.
    ///
    /// Validation is identical to [`Slab::free`]: index range, occupancy,
    /// generation. The returned borrow is tied to this `&mut self` call,
    /// so no other slab operation can run while the caller holds the slot.
    // CEP:WHAT: Resolves a validated live handle to its slot's exclusive byte range.
    // CEP:WHY: design.md 4.3 lifetime validation; every object access revalidates the full slot state, so a stale or forged handle can never reach slot memory, and the borrow tie prevents aliasing between the slot view and slab control state.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidSlot, SlotNotLive, or StaleHandle exactly as free; no state mutation occurs on any path.
    // CEP:ASSUMES: The handle is an untrusted u64.
    // CEP:COST: O(1); three checks plus one slice split.
    // CEP:EVIDENCE: unit test test_free_refuses_forged_and_stale_handles; Kani harness MEM-b09.
    // CEP:SECURITY: Use-after-free discharge for the access path (design.md 4.5): the generation check refuses handles from any previous epoch of the slot.
    // CEP:ID: MEM-a51
    pub fn slot_mut(&mut self, handle: SlotHandle) -> Result<&mut [u8], HeapError> {
        let index = self.validate_live(handle)?;
        let (start, end) = self.slot_bounds(index)?;
        match self.backing.get_mut(start..end) {
            Some(slot) => Ok(slot),
            None => Err(HeapError::InvalidSlot),
        }
    }

    /// Number of live allocations.
    // CEP:WHAT: Returns the live-allocation counter.
    // CEP:WHY: design.md 4.3 memory statistics; the counter is the O(1) accounting source whose agreement with live_popcount is the crate's consistency invariant.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The counter is maintained by construction and the accounting invariant (Kani harness MEM-b10).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_stats_invariant_lcg_interleavings; Kani harness MEM-b10.
    #[inline]
    pub const fn live_count(&self) -> u64 {
        self.live
    }

    /// Number of free slots.
    // CEP:WHAT: Returns the free-slot count implied by the accounting counter.
    // CEP:WHY: design.md 4.3 memory statistics; deriving free from capacity minus live avoids a second mutable counter needing its own proof.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor; the subtraction cannot underflow because the invariant live <= capacity holds by construction and proof.
    // CEP:ASSUMES: Invariant live_count <= capacity; enforced by construction and Kani harness MEM-b10.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: Kani harness MEM-b10.
    #[inline]
    pub const fn free_count(&self) -> u64 {
        self.meta.len() as u64 - self.live
    }

    /// Total slot capacity of the metadata slice.
    // CEP:WHAT: Returns the slab's slot capacity.
    // CEP:WHY: Accounting and exhaustion tests need the capacity; deriving it from the metadata length keeps one source of truth.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The metadata length equals the validated capacity; enforced at construction.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_config_validation_matrix.
    #[inline]
    pub const fn capacity(&self) -> u64 {
        self.meta.len() as u64
    }

    /// Counts live slots by direct metadata inspection, independent of the
    /// accounting counter.
    // CEP:WHAT: Counts occupied slots by scanning the metadata, independent of the live counter.
    // CEP:WHY: Crate invariant consistency needs a second, differently-computed source of truth so counter drift is detectable corruption, not silent failure (standards 66.1).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(capacity); one occupancy test per slot.
    // CEP:EVIDENCE: unit test test_stats_invariant_lcg_interleavings; Kani harness MEM-b10.
    // CEP:ID: MEM-a52
    pub fn live_popcount(&self) -> u64 {
        let mut count = 0;
        let mut index = 0;
        while index < self.meta.len() {
            if self.meta[index].allocated {
                count += 1;
            }
            index += 1;
        }
        count
    }

    /// Complete read-only state witness: live counter, free-list head, and
    /// the metadata slice.
    // CEP:WHAT: Returns the complete slab control state as a read-only snapshot (counter, free head, metadata slice).
    // CEP:WHY: Transactionality checks compare state before and after a refused operation over every mutable control field; integration tests sit outside the crate boundary and cannot read the crate-private fields, so one total read-only witness keeps the property checkable without exposing any mutation.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The witness is read-only; callers can compare but not mutate.
    // CEP:COST: O(1); one tuple of existing references.
    // CEP:EVIDENCE: unit test test_free_refuses_forged_and_stale_handles (state-unchanged assertions).
    // CEP:ID: MEM-a53
    #[inline]
    pub fn state(&self) -> (u64, Option<u32>, &[SlotMeta]) {
        (self.live, self.free_head, self.meta)
    }

    /// Validates a handle against the metadata: range, occupancy,
    /// generation. Crate-visible so the typed slot layer (ticket CEP-105)
    /// runs the identical validation before its type-tag check.
    // CEP:WHAT: Runs the three-stage handle validation and returns the slot index (crate-visible for the typed layer).
    // CEP:WHY: free, free_with_finalize, and slot_mut share one validation sequence so the fail-closed order (bounds, occupancy, generation) cannot drift between call sites; the typed layer's free_typed reuses it so the tag check runs after, never instead of, the lifetime validation.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidSlot, SlotNotLive, or StaleHandle per the documented order; no mutation.
    // CEP:ASSUMES: The handle is an untrusted u64.
    // CEP:COST: O(1); three checks.
    // CEP:EVIDENCE: Kani harness MEM-b09; unit test test_free_refuses_forged_and_stale_handles.
    pub(crate) fn validate_live(&self, handle: SlotHandle) -> Result<u32, HeapError> {
        let index = handle.slot_index();
        if index as usize >= self.meta.len() {
            return Err(HeapError::InvalidSlot);
        }
        let meta_entry = self.meta[index as usize];
        if !meta_entry.allocated {
            return Err(HeapError::SlotNotLive);
        }
        if meta_entry.generation != handle.generation() {
            return Err(HeapError::StaleHandle);
        }
        Ok(index)
    }

    /// Computes a slot's byte bounds in the backing store.
    // CEP:WHAT: Computes the (start, end) byte range of one slot with checked arithmetic.
    // CEP:WHY: Every byte access funnels through one checked bounds computation; the checked u64 widening means absurd indices classify as typed errors instead of wrapping (standards 66.2).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns Overflow when the widened product or sum leaves the u64 or usize domain and InvalidSlot when the range crosses the backing store; both arms are unreachable within the validated construction invariant (index < capacity, object_size * capacity == backing length) and are retained defense (standards 23.7).
    // CEP:ASSUMES: index was range-validated by the caller; the construction invariant bounds the product.
    // CEP:COST: O(1); two multiplications, one addition, two domain conversions, one comparison.
    // CEP:EVIDENCE: Kani harness MEM-b10 (write bounds); unit test test_config_validation_matrix.
    fn slot_bounds(&self, index: u32) -> Result<(usize, usize), HeapError> {
        let start = match (index as u64).checked_mul(self.object_size as u64) {
            Some(start) => start,
            None => return Err(HeapError::Overflow),
        };
        let end = match start.checked_add(self.object_size as u64) {
            Some(end) => end,
            None => return Err(HeapError::Overflow),
        };
        let start_index = match usize::try_from(start) {
            Ok(start_index) => start_index,
            Err(_) => return Err(HeapError::Overflow),
        };
        let end_index = match usize::try_from(end) {
            Ok(end_index) => end_index,
            Err(_) => return Err(HeapError::Overflow),
        };
        if end_index > self.backing.len() {
            return Err(HeapError::InvalidSlot);
        }
        Ok((start_index, end_index))
    }

    /// Decodes a free-list link into the next head, or None at the end.
    // CEP:WHAT: Validates a link value as either the end sentinel or an in-range slot index.
    // CEP:WHY: The link is read back from slot bytes; the domain check keeps a hypothetically corrupted link from turning into an out-of-range free_head, classifying it as a typed error instead.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidSlot when the link is neither the sentinel nor an in-range index; no mutation.
    // CEP:ASSUMES: Links are written by this slab only; the check is retained defense over an invariant path (Kani harness MEM-b10 walks the list and pins every link in domain).
    // CEP:COST: O(1); one comparison, one conversion, one comparison.
    // CEP:EVIDENCE: Kani harness MEM-b10.
    fn link_target(&self, link: u64) -> Result<Option<u32>, HeapError> {
        if link == FREE_LINK_END {
            return Ok(None);
        }
        let index = match u32::try_from(link) {
            Ok(index) => index,
            Err(_) => return Err(HeapError::InvalidSlot),
        };
        if index as usize >= self.meta.len() {
            return Err(HeapError::InvalidSlot);
        }
        Ok(Some(index))
    }

    /// Releases a validated live slot: poison, relink, metadata, counters.
    // CEP:WHAT: Pushes a live slot onto the free-list head with poison fill, link write, generation advance, and counter update.
    // CEP:WHY: free, free_with_finalize, and the alloc_with_init rollback share one release sequence so the reclamation contract (link integrity, generation advance, accounting) is defined exactly once and proven once.
    // CEP:STATUS: complete
    // CEP:FAILURE: Propagates only the unreachable slot_bounds and link-write typed errors (retained defense); every reachable path succeeds.
    // CEP:ASSUMES: The caller validated the slot is live; enforced by the private call sites.
    // CEP:COST: O(1); at most one object-length fill, one link write, two metadata writes, one counter update.
    // CEP:EVIDENCE: Kani harness MEM-b10 (accounting and write bounds on the release path).
    fn release_slot(&mut self, index: u32) -> Result<(), HeapError> {
        let (start, end) = self.slot_bounds(index)?;
        if self.poison_on_free {
            SlotBytes::new(&mut self.backing[start..end]).fill(POISON_BYTE);
        }
        let link = match self.free_head {
            Some(head) => head as u64,
            None => FREE_LINK_END,
        };
        SlotBytes::new(&mut self.backing[start..end]).write_u64_le(FREE_LINK_OFFSET, link)?;
        self.meta[index as usize] = SlotMeta::freed(self.meta[index as usize].generation);
        self.free_head = Some(index);
        self.live -= 1;
        Ok(())
    }
}
