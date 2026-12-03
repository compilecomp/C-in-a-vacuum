// CEP:FILE: source/kernel/civ-capability/src/table.rs
// CEP:WHAT: The capability table state machine: free-list slot allocation with generational handles, attenuation-only derivation with parent linkage, fail-closed lookup, single-target revocation, and caller-scratch cascading revocation.
// CEP:WHY: design.md 9.1 requires capability representation, allocation, validation, derivation, attenuation, transfer, and revocation with capability integrity as a mandatory system proof (design.md 21); a generation-stamped slot table with an intrusive free list and parent links makes forgery, stale handles, escalation, and subtree survival all fail closed at one checked boundary.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Every operation returns a typed error (CapabilityError) instead of panicking; failed operations leave state unchanged; no allocation; no I/O.
// CEP:ASSUMES: Generation counters are u32 and advance only on revoke; a slot revocated 2^32 times wraps its generation (residual risk recorded in security/threat_model.md TM-3 and crate docs); the table is single-owner, not Sync/Send beyond the backing store's autotraits; revoke_subtree borrows a caller-provided worklist whose length must cover the slot capacity.
// CEP:COST: alloc/derive O(1) via the intrusive free list (ticket CEP-13, closed at this increment); revoke and lookup O(1) with O(1) intrusive unlink; revoke_subtree O(revoked) via the intrusive parent-to-child index (ticket CEP-16, closed at this increment); all allocation-free.
// CEP:EVIDENCE: unit tests in source/kernel/civ-capability/tests/capability_tests.rs and tests/cascade_tests.rs; Kani proofs proof_derive_never_escalates, proof_lookup_fail_closed, proof_revoke_closes_access, proof_handle_space_no_panic, proof_invariant_slots_consistent, proof_cascade_closes_descendants, proof_free_list_covers_free_slots.
// CEP:SECURITY: This is the kernel authority boundary (design.md 9.1, threat model TM-3); handles are untrusted u64 values, derivation refuses escalation over the full input space, revocation closes access permanently for the named handle, and subtree revocation invalidates every capability derived from the revoked root (ticket CIV-5, closed at this increment).

//! Capability table state machine.

use crate::error::CapabilityError;
use crate::rights::{Rights, RIGHT_GRANT};

/// One capability slot: rights, target object, generation, and occupancy.
///
/// The backing store is a caller-provided slice of these entries; the
/// uninitialized value is [`SlotEntry::empty`], and the table overwrites
/// every slot with it at construction so caller memory never surfaces as a
/// phantom capability (crate invariant 4 analog of the frame allocator).
// CEP:WHAT: One capability slot holding rights, target object, generation, and occupancy.
// CEP:WHY: A plain-data slot keeps the table's storage inspectable and Copy-safe while fields stay private so occupancy and generation can only change through the checked table operations.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: Generation semantics (advance on revoke, reset at construction) are enforced exclusively by CapabilityTable; enforced by private fields.
// CEP:COST: O(1) per field access; Copy type with no drop glue.
// CEP:EVIDENCE: cargo test -p civ-capability test_table_initializes_backing.
// CEP:SECURITY: Slot contents are the stored authority; private fields prevent forgery of occupancy or generation outside the table.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct SlotEntry {
    // Crate-visible for the CEP-SMT-01 transactionality state witness.
    pub(crate) rights: Rights,
    pub(crate) object: u64,
    pub(crate) generation: u32,
    // Packed parent handle recorded at derivation; None for roots.
    pub(crate) parent: Option<u64>,
    // Intrusive parent-to-child index (ticket CEP-16): the head of the
    // doubly-linked sibling chain of this slot's live derived children.
    // Meaningful only while the slot is allocated.
    pub(crate) child_head: Option<u32>,
    // Intrusive sibling links inside the parent's child chain; chain-consistent
    // exactly while the recorded parent is live (crate invariant 6), so a slot
    // whose parent was revoked carries cleared-else-stale links that no
    // operation ever follows (every reader validates the parent first).
    pub(crate) next_sibling: Option<u32>,
    pub(crate) prev_sibling: Option<u32>,
    // Intrusive free-list link to the next free slot; meaningful only
    // while the slot is unallocated.
    pub(crate) next_free: Option<u32>,
    pub(crate) allocated: bool,
}

impl SlotEntry {
    /// The uninitialized slot value.
    // CEP:WHAT: Constructs the empty, unallocated slot value.
    // CEP:WHY: Caller-provided backing memory must never surface as a live capability; a single named empty value makes the initialization contract mechanical.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); constant fold.
    // CEP:EVIDENCE: cargo test -p civ-capability test_table_initializes_backing (exercises the initialization semantics end to end).
    #[inline]
    pub const fn empty() -> Self {
        Self {
            rights: Rights::none(),
            object: 0,
            generation: 0,
            parent: None,
            child_head: None,
            next_sibling: None,
            prev_sibling: None,
            next_free: None,
            allocated: false,
        }
    }
}

/// An opaque capability handle: slot index in the low 32 bits, generation in the high 32 bits.
///
/// Holders treat this as an opaque u64; any value can be presented to
/// [`CapabilityTable::lookup`], which fails closed unless the slot index is
/// in range, the slot is allocated, and the generation matches (threat
/// model TM-3).
// CEP:WHAT: The opaque authority token packing a slot index and generation into one u64.
// CEP:WHY: A register-sized opaque token makes capability transfer cheap while keeping the encoding forgeable-only-by-guessing; resolution validates every component.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: The encoding is validated only at resolution time; the type itself accepts any packed value by design (TM-3 adversary model).
// CEP:COST: O(1) pack/unpack; Copy type with no drop glue.
// CEP:EVIDENCE: cargo test -p civ-capability test_handle_roundtrip_encoding; Kani proof proof_handle_space_no_panic.
// CEP:SECURITY: The token carries authority; it leaks no table internals beyond what a successful lookup returns.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Handle(u64);

impl Handle {
    /// Packs a slot index and generation into a handle.
    // CEP:WHAT: Packs a slot index and generation into the opaque handle encoding.
    // CEP:WHY: One u64 handle keeps the authority token register-sized; packing is the only place the encoding is defined, so forging requires guessing the whole u64 (threat model TM-3).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none; any index/generation pair is encodable, resolution validates.
    // CEP:COST: O(1); one shift and one OR.
    // CEP:EVIDENCE: cargo test -p civ-capability test_handle_roundtrip_encoding.
    // CEP:OPTIMAL: lower-bound optimal
    // CEP:OPTPROOF: the observable behavior is one shift-OR; no implementation performs fewer operations. Benchmark receipt pending the CIV-4 hardware contract (ticket CEP-91).
    #[inline]
    pub const fn pack(slot_index: u32, generation: u32) -> Self {
        Self(((generation as u64) << 32) | slot_index as u64)
    }

    /// Slot index component of the handle.
    // CEP:WHAT: Extracts the slot index from the handle encoding.
    // CEP:WHY: Lookup's bounds check needs the index; extraction here keeps the encoding defined in one place.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one mask.
    // CEP:EVIDENCE: cargo test -p civ-capability test_handle_roundtrip_encoding.
    #[inline]
    pub const fn slot_index(self) -> u32 {
        self.0 as u32
    }

    /// Generation component of the handle.
    // CEP:WHAT: Extracts the generation from the handle encoding.
    // CEP:WHY: Lookup's staleness check compares this against the slot's live generation.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one shift.
    // CEP:EVIDENCE: cargo test -p civ-capability test_handle_roundtrip_encoding.
    #[inline]
    pub const fn generation(self) -> u32 {
        (self.0 >> 32) as u32
    }

    /// The raw handle value.
    // CEP:WHAT: Returns the raw u64 handle value.
    // CEP:WHY: Handles cross process boundaries as raw values (design.md 9.1 capability transfer); explicit conversion marks that boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-capability test_handle_roundtrip_encoding.
    #[inline]
    pub const fn as_raw(self) -> u64 {
        self.0
    }

    /// Unpacks a raw value; every u64 is a legal handle encoding.
    // CEP:WHAT: Rebuilds a handle from a raw u64 value.
    // CEP:WHY: Capability transfer (design.md 9.1) and cascading revocation consume handles as raw values crossing process and subsystem boundaries; one explicit unpacking constructor keeps the encoding defined in one place while resolution validates every component.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function by design.
    // CEP:ASSUMES: The raw value is untrusted; no assumption is made about its provenance; resolution and revocation validate.
    // CEP:COST: O(1); single register move.
    // CEP:EVIDENCE: cargo test -p civ-capability test_handle_roundtrip_encoding; Kani proof proof_lookup_fail_closed over the full u64 handle space.
    #[inline]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }
}

/// A fixed-capability table over a caller-provided backing store.
// CEP:WHAT: The capability table state machine over a caller-provided slot backing store.
// CEP:WHY: Centralizing allocation, derivation, revocation, and resolution in one checked state machine makes the authority boundary single-gated and provable.
// CEP:STATUS: partial
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CIV-5
// CEP:FAILURE: Every operation returns a typed error instead of panicking; failed operations leave state unchanged.
// CEP:ASSUMES: Single-owner access; capacity within u32::MAX slots (validated at construction); generation semantics per revoke.
// CEP:COST: alloc/derive O(capacity) first-fit scan; revoke and lookup O(1); all allocation-free.
// CEP:EVIDENCE: unit tests in tests/capability_tests.rs; Kani harnesses in src/proofs.rs; registry entries CS-a08..a12.
// CEP:SECURITY: The kernel authority boundary (design.md 9.1, TM-3); cascading revocation is the declared subset (crate docs).
#[derive(Debug)]
pub struct CapabilityTable<'a> {
    // Crate-visible for the CEP-SMT-01 transactionality state witness.
    pub(crate) slots: &'a mut [SlotEntry],
    pub(crate) allocated: u64,
    // Head of the intrusive free list threaded through SlotEntry::next_free;
    // None exactly when no slot is free.
    pub(crate) free_head: Option<u32>,
}

impl<'a> CapabilityTable<'a> {
    /// Validates the backing store and initializes every slot to the empty value.
    // CEP:WHAT: Constructs a capability table over a caller-provided slot backing store, initializing every slot to EMPTY.
    // CEP:WHY: All structural validation happens once here so later operations rely on a proven-valid state; the full initialization pass discharges the no-phantom-capability obligation for caller-supplied memory.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns CapabilityError::InvalidArgument for a zero-length backing store or one longer than u32::MAX slots (the handle-encoding ceiling; without it the slot-index narrowing in alloc/derive would silently truncate, standards 66.2); no panic on any input; the backing store is written only after validation succeeds. Lifetime assumption: the table resets every generation to zero, so handles held across a dropped table instance over reused backing are invalid by contract, not by detection (declared residual, threat model TM-3).
    // CEP:ASSUMES: The caller owns the backing store exclusively for the table's lifetime; enforced by the mutable borrow.
    // CEP:COST: O(capacity) for the one-time initialization and free-chain pass; O(1) validation.
    // CEP:OPTIMAL: lower-bound optimal
    // CEP:OPTPROOF: a table over caller-supplied slots cannot guarantee a deterministic fresh state without writing every slot once; the construction performs exactly that pass (initialization fused with the reverse-order free-chain build, one write per slot) plus O(1) validation. Benchmark receipt pending the CIV-4 hardware contract (ticket CEP-91).
    // CEP:EVIDENCE: cargo test -p civ-capability test_table_rejects_empty_backing, test_alloc_returns_usable_handle; Kani proof proof_handle_space_no_panic.
    // CEP:SECURITY: Backing contents are untrusted (threat model TM-1/TM-2); uninitialized memory must never resolve as a capability.
    // CEP:ID: CS-a01
    pub fn new(backing: &'a mut [SlotEntry]) -> Result<Self, CapabilityError> {
        if backing.is_empty() || backing.len() > u32::MAX as usize {
            return Err(CapabilityError::InvalidArgument);
        }
        let mut head: Option<u32> = None;
        for (index, slot) in backing.iter_mut().enumerate().rev() {
            *slot = SlotEntry::empty();
            slot.next_free = head;
            head = Some(index as u32);
        }
        Ok(Self {
            slots: backing,
            allocated: 0,
            free_head: head,
        })
    }

    /// Allocates a slot holding `rights` on `object` and returns its handle.
    // CEP:WHAT: Allocates a new capability with the requested rights on the target object.
    // CEP:WHY: design.md 9.1 capability allocator; the first-fit scan over slots keeps the implementation minimal and total, with the cost bound documented and the free-list alternative tracked for the process-manager workload.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns TableFull when no slot is free; state is unchanged on error.
    // CEP:ASSUMES: none beyond construction invariants.
    // CEP:COST: O(1); one pop, five field writes, one accounting update.
    // CEP:OPTIMAL: lower-bound optimal
    // CEP:OPTPROOF: allocating one capability requires at least one slot write, one accounting update, and choosing a free slot; the free list makes the choice one pop (ticket CEP-13, closed at this increment), so the implementation performs exactly the lower-bound work. Benchmark receipt pending the CIV-4 hardware contract (ticket CEP-91).
    // CEP:EVIDENCE: cargo test -p civ-capability test_alloc_returns_usable_handle, test_table_exhaustion_exact, test_free_list_lifo_reuse; Kani proofs proof_invariant_slots_consistent, proof_free_list_covers_free_slots.
    // CEP:ID: CS-a02
    pub fn alloc(&mut self, object: u64, rights: Rights) -> Result<Handle, CapabilityError> {
        let index = self.pop_free()?;
        let slot = &mut self.slots[index as usize];
        slot.rights = rights;
        slot.object = object;
        slot.parent = None;
        // The child index is written here as well as cleared at revoke so the
        // slot-write discipline stays total: every authority-relevant field is
        // assigned on every allocation, never inherited from prior occupancy.
        slot.child_head = None;
        slot.next_sibling = None;
        slot.prev_sibling = None;
        slot.allocated = true;
        self.allocated += 1;
        Ok(Handle::pack(index, slot.generation))
    }

    /// Pops the free-list head; `None` classifies as a full table.
    // CEP:WHAT: Removes and returns the free-list head slot index.
    // CEP:WHY: The intrusive free list (ticket CEP-13, closed at this increment) makes free-slot choice O(1); one pop primitive keeps alloc and derive on a single shared, provable path.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns TableFull when the list is empty; leaves state unchanged.
    // CEP:ASSUMES: free_head is None exactly when no slot is free; enforced by construction, pop/push pairing, and Kani proof proof_free_list_covers_free_slots.
    // CEP:COST: O(1); two loads and two stores.
    // CEP:EVIDENCE: cargo test -p civ-capability test_table_exhaustion_exact, test_free_list_lifo_reuse; Kani proof proof_free_list_covers_free_slots.
    fn pop_free(&mut self) -> Result<u32, CapabilityError> {
        let index = match self.free_head {
            Some(index) => index,
            None => return Err(CapabilityError::TableFull),
        };
        self.free_head = self.slots[index as usize].next_free;
        Ok(index)
    }

    /// Derives a child capability from a resolved parent; refuses escalation and grant-less parents.
    // CEP:WHAT: Creates a child capability whose rights are the requested subset of the parent's rights on the parent's object.
    // CEP:WHY: Attenuation-only derivation is the core authority invariant (design.md 9.1, threat model TM-3); the RIGHT_GRANT check separates use authority from delegation authority, and both checks run before any mutation so a refused derive leaves the table unchanged.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns ParentInvalid for an unresolvable parent handle, GrantDenied when the parent lacks RIGHT_GRANT, Escalation when the request exceeds the parent's rights, TableFull when no slot is free; every check runs before any mutation, so state is bit-for-bit unchanged on every error path.
    // CEP:ASSUMES: none beyond construction invariants; parent handle is untrusted.
    // CEP:COST: O(1); three checks, one free-list pop, eight field writes, one accounting update, one O(1) index insertion.
    // CEP:OPTIMAL: lower-bound optimal
    // CEP:OPTPROOF: derivation requires resolving the parent (bounds, occupancy, generation), two right comparisons, choosing a free slot, and one slot write; the free-list pop makes the choice O(1) (ticket CEP-13, closed at this increment), so the implementation performs exactly the lower-bound work.
    // CEP:SECURITY: Escalation refusal is the mandatory capability-integrity property (design.md 21); the Kani harness proves refusal over the full u64 rights space, not sampled inputs.
    // CEP:EVIDENCE: cargo test -p civ-capability test_derive_attenuates, test_derive_refuses_escalation, test_derive_requires_grant_right; Kani proofs proof_derive_never_escalates, proof_free_list_covers_free_slots.
    // CEP:ID: CS-a03
    pub fn derive(&mut self, parent: Handle, requested: Rights) -> Result<Handle, CapabilityError> {
        let slot_index = parent.slot_index() as usize;
        if slot_index >= self.slots.len() {
            return Err(CapabilityError::ParentInvalid);
        }
        let parent_slot = self.slots[slot_index];
        if !parent_slot.allocated || parent_slot.generation != parent.generation() {
            return Err(CapabilityError::ParentInvalid);
        }
        if !parent_slot
            .rights
            .contains_all(Rights::from_raw(RIGHT_GRANT))
        {
            return Err(CapabilityError::GrantDenied);
        }
        if !parent_slot.rights.contains_all(requested) {
            return Err(CapabilityError::Escalation);
        }
        let index = self.pop_free()?;
        // Push the child onto the parent's doubly-linked sibling chain first:
        // O(1) insertion here makes both single-target revocation (O(1) unlink)
        // and cascading discovery (O(revoked) walk) allocation-free (ticket
        // CEP-16, closed at this increment).
        let previous_head = self.slots[slot_index].child_head;
        {
            let slot = &mut self.slots[index as usize];
            slot.rights = requested;
            slot.object = parent_slot.object;
            slot.parent = Some(parent.as_raw());
            slot.child_head = None;
            slot.next_sibling = previous_head;
            slot.prev_sibling = None;
            slot.allocated = true;
        }
        if let Some(head) = previous_head {
            self.slots[head as usize].prev_sibling = Some(index);
        }
        self.slots[slot_index].child_head = Some(index);
        self.allocated += 1;
        Ok(Handle::pack(index, self.slots[index as usize].generation))
    }

    /// Revokes a capability: the named handle never resolves again.
    // CEP:WHAT: Invalidates the capability named by the handle by advancing the slot's generation and freeing the slot.
    // CEP:WHY: Revocation must close access permanently for the named handle (crate invariant 3, threat model TM-3); advancing the generation makes every outstanding copy of the handle stale, and freeing the slot allows reuse that still cannot match old handles.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidSlot for out-of-range indices, SlotEmpty for unallocated slots, StaleHandle for generation mismatches; state is unchanged on error. A slot whose generation counter reaches u32::MAX is freed and its counter wraps per the documented residual risk (threat model TM-3).
    // CEP:ASSUMES: Generation wrap after 2^32 revocations of one slot can alias a pre-wrap handle with generation 0; the residual is recorded in security/threat_model.md TM-3 and the crate invariants, not silently assumed (standards Law 2).
    // CEP:COST: O(1); one compare, one O(1) intrusive unlink guarded by parent liveness, one generation advance, one flag clear, one free-list push.
    // CEP:OPTIMAL: lower-bound optimal
    // CEP:OPTPROOF: correct revocation requires the same three checks lookup performs plus the writes the contract demands (generation advance, occupancy clear, rights scrub, object scrub, parent scrub, child-index scrub) and returning the slot to the free pool; the free-list push and the doubly-linked unlink are one store each (ticket CEP-16, closed at this increment), so the implementation performs exactly that. Benchmark receipt pending the CIV-4 hardware contract (ticket CEP-91).
    // CEP:SECURITY: Revocation-closes-access is a mandatory system proof (design.md 21); the Kani harness proves the property over symbolic handles, and revoking the slot does not clear the free-list chain of any other slot.
    // CEP:EVIDENCE: cargo test -p civ-capability test_revoke_closes_access, test_revoke_state_unchanged_on_error; Kani proofs proof_revoke_closes_access, proof_free_list_covers_free_slots.
    // CEP:ID: CS-a04
    pub fn revoke(&mut self, handle: Handle) -> Result<(), CapabilityError> {
        let slot_index = handle.slot_index() as usize;
        if slot_index >= self.slots.len() {
            return Err(CapabilityError::InvalidSlot);
        }
        if !self.slots[slot_index].allocated {
            return Err(CapabilityError::SlotEmpty);
        }
        if self.slots[slot_index].generation != handle.generation() {
            return Err(CapabilityError::StaleHandle);
        }
        // Unlink from the recorded parent's sibling chain only while that
        // parent is live and this slot is a member of its chain (crate
        // invariant 6); a dead parent's chain died with the parent, so the
        // guard also keeps stale links from ever being followed. The guard
        // inherits the documented generational-wrap residual (TM-3): a slot
        // reoccupied after 2^32 revocations could re-match a recorded raw.
        // The link copies and the surgery run before the target-slot borrow so
        // the two index mutations stay disjoint borrows.
        let parent_raw = self.slots[slot_index].parent;
        let previous = self.slots[slot_index].prev_sibling;
        let next = self.slots[slot_index].next_sibling;
        if let Some(parent_raw) = parent_raw {
            let parent_index = parent_raw as u32 as usize;
            if parent_index < self.slots.len()
                && self.slots[parent_index].allocated
                && self.slots[parent_index].generation == (parent_raw >> 32) as u32
            {
                match previous {
                    Some(previous) => self.slots[previous as usize].next_sibling = next,
                    None => self.slots[parent_index].child_head = next,
                }
                if let Some(next) = next {
                    self.slots[next as usize].prev_sibling = previous;
                }
            }
        }
        let slot = &mut self.slots[slot_index];
        slot.generation = slot.generation.wrapping_add(1);
        slot.allocated = false;
        slot.rights = Rights::none();
        slot.object = 0;
        slot.parent = None;
        slot.child_head = None;
        slot.next_sibling = None;
        slot.prev_sibling = None;
        slot.next_free = self.free_head;
        self.free_head = Some(handle.slot_index());
        self.allocated -= 1;
        Ok(())
    }

    /// Revokes a capability and, transitively, every capability derived from
    /// it; returns the number of revoked capabilities.
    // CEP:ID: CS-b04
    // CEP:WHAT: Cascading revocation: invalidates the named capability and every direct or transitive derivation of it, using a caller-provided worklist.
    // CEP:WHY: design.md 9.1 revocation semantics and the capability-integrity system proof (design.md 21) require that revoking a parent closes access through every capability derived from it (ticket CIV-5, closed at this increment); the intrusive parent-to-child index recorded at derivation time (ticket CEP-16, closed at this increment) makes subtree invalidation fail closed, allocation-free, and linear in the subtree size.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidSlot, SlotEmpty, or StaleHandle for the root handle exactly as revoke classifies, and WorklistTooSmall when the worklist cannot cover the slot capacity; every validation runs before any mutation, so state is bit-for-bit unchanged on every error path. A mid-cascade revoke failure is unreachable within the model (each collected handle was live when collected, the collection pass is read-only, and the cascade performs no other mutation); the error propagation is retained defense (standards 23.7).
    // CEP:ASSUMES: The worklist is caller-provided scratch of at least the slot capacity, borrowed exclusively for the call; the derivation forest is acyclic (a child's parent was live before the child existed, so parent raw chains strictly decrease in slot birth order and stale-generation links never re-enter a live chain); the intrusive sibling links are chain-consistent exactly while the recorded parent is live (crate invariant 6), which is the only form the collection pass follows.
    // CEP:COST: O(revoked) per cascade: the collection pass is a read-only walk of the intrusive child index (each slot entered at most twice, once descending and once ascending) and the revocation pass is one O(1) guarded unlink per member; zero allocation, worklist scratch unchanged (ticket CEP-16, closed at this increment).
    // CEP:OPTIMAL: lower-bound optimal
    // CEP:OPTPROOF: the cascade must invalidate every member of the derivation subtree exactly once, so any implementation performs at least one unit of work per member; the parent-to-child index (O(capacity) extra state, ticket CEP-16) removes the representation constraint the parent-only links imposed, and the walk plus the per-member unlink perform exactly the per-member work. Benchmark receipt pending the CIV-4 hardware contract (ticket CEP-91).
    // CEP:OPTNOTE: the pre-index implementation scanned the slot array once per revoked capability (O(revoked * capacity)) because the slot array recorded only child-to-parent edges; the intrusive child index added at derive time closed that gap without allocation and without changing the caller contract.
    // CEP:SECURITY: Subtree closure is the authority-boundary property (design.md 21, threat model TM-3): a derived capability cannot outlive its parent's revocation; the Kani harness proof_cascade_closes_descendants pins closure over the bounded model and proof_cascade_collects_exactly_subtree pins the collected set against the parent-link definition of the subtree.
    // CEP:EVIDENCE: cargo test -p civ-capability test_cascade_invalidates_descendants, test_cascade_siblings_survive, and the cascade-index matrix in tests/cascade_index_tests.rs; Kani proofs proof_cascade_closes_descendants, proof_cascade_collects_exactly_subtree, proof_child_index_integrity.
    pub fn revoke_subtree(
        &mut self,
        handle: Handle,
        worklist: &mut [u64],
    ) -> Result<u64, CapabilityError> {
        let slot_index = handle.slot_index() as usize;
        if slot_index >= self.slots.len() {
            return Err(CapabilityError::InvalidSlot);
        }
        if !self.slots[slot_index].allocated {
            return Err(CapabilityError::SlotEmpty);
        }
        if self.slots[slot_index].generation != handle.generation() {
            return Err(CapabilityError::StaleHandle);
        }
        if worklist.len() < self.slots.len() {
            return Err(CapabilityError::WorklistTooSmall);
        }
        // Pass 1 (read-only): collect the packed handle of every live subtree
        // member in prefix order by walking the intrusive child index. Each
        // slot is visited at most twice (descending and ascending), each slot
        // is collected exactly once, and the walk stays inside the root's live
        // subtree because it only follows chain links whose parent is live and
        // stops when the walk returns to the cascade root.
        let mut count: usize = 0;
        let mut cursor: Option<usize> = Some(slot_index);
        let mut ascending = false;
        while let Some(current) = cursor {
            let slot = self.slots[current];
            if !ascending {
                // Unreachable for an acyclic forest (each slot collected once,
                // at most `slots.len()` members); retained as fail-closed
                // defense so a future invariant break cannot overflow scratch.
                if count >= worklist.len() {
                    return Err(CapabilityError::WorklistTooSmall);
                }
                worklist[count] = Handle::pack(current as u32, slot.generation).as_raw();
                count += 1;
                if let Some(child) = slot.child_head {
                    cursor = Some(child as usize);
                    continue;
                }
            }
            if current == slot_index {
                // The cascade root's subtree is complete; its own sibling
                // links belong to the parent's chain outside this subtree
                // and are never followed.
                cursor = None;
            } else if let Some(next) = slot.next_sibling {
                cursor = Some(next as usize);
                ascending = false;
            } else {
                match slot.parent {
                    Some(parent_raw) => {
                        let parent_index = parent_raw as u32 as usize;
                        let parent_live = parent_index < self.slots.len()
                            && self.slots[parent_index].allocated
                            && self.slots[parent_index].generation == (parent_raw >> 32) as u32;
                        cursor = if parent_live {
                            Some(parent_index)
                        } else {
                            None
                        };
                        ascending = true;
                    }
                    None => cursor = None,
                }
            }
        }
        // Pass 2: revoke every collected member through the single-target
        // revoke path. Prefix order means each member's parent is revoked
        // first, so the guarded unlink takes the dead-parent path and no
        // stale link is ever followed.
        let mut revoked: u64 = 0;
        for raw in worklist[..count].iter() {
            self.revoke(Handle::from_raw(*raw))?;
            revoked += 1;
        }
        Ok(revoked)
    }

    /// Resolves a handle to its rights and target object; fails closed on anything else.
    // CEP:WHAT: Validates a handle and returns the capability's rights and target object.
    // CEP:WHY: Every authority check in the kernel reduces to this one total, fail-closed resolution (design.md 9.1 capability validation, threat model TM-3); a single gate keeps the security property provable.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidSlot when the slot index is outside the table, SlotEmpty when the slot is unallocated, StaleHandle when the generation does not match; no other outcome exists for any u64 input.
    // CEP:ASSUMES: The handle is an untrusted u64; no assumption is made about its provenance.
    // CEP:COST: O(1); one bounds check, one occupancy check, one generation compare.
    // CEP:OPTIMAL: lower-bound optimal
    // CEP:OPTPROOF: fail-closed validation requires exactly the three checks the implementation performs, and resolution is two register reads. Benchmark receipt pending the CIV-4 hardware contract (ticket CEP-91).
    // CEP:SECURITY: Forgery resistance is the TM-3 discharge: any u64 either resolves correctly or fails closed; the Kani harness runs the full input space. Timing policy (standards 22.9): lookup is not constant time with respect to the handle (three sequenced checks and slot-indexed access are the documented API contract); it processes no secret material, and the cache-footprint residual for handle-dependent branching is deferred under CIV-3.
    // CEP:EVIDENCE: cargo test -p civ-capability test_lookup_fail_closed, test_stale_handle_fails_closed, test_forged_generation_fails; Kani proof proof_lookup_fail_closed.
    // CEP:ID: CS-a05
    pub fn lookup(&self, handle: Handle) -> Result<(Rights, u64), CapabilityError> {
        let slot_index = handle.slot_index() as usize;
        if slot_index >= self.slots.len() {
            return Err(CapabilityError::InvalidSlot);
        }
        let slot = &self.slots[slot_index];
        if !slot.allocated {
            return Err(CapabilityError::SlotEmpty);
        }
        if slot.generation != handle.generation() {
            return Err(CapabilityError::StaleHandle);
        }
        Ok((slot.rights, slot.object))
    }

    /// Resolves a handle to its rights only.
    // CEP:WHAT: Returns the rights of the capability named by the handle.
    // CEP:WHY: Most authority checks need only the rights; a dedicated accessor avoids destructuring tuples at call sites.
    // CEP:STATUS: complete
    // CEP:FAILURE: Inherits lookup's fail-closed classification exactly.
    // CEP:ASSUMES: none beyond lookup.
    // CEP:COST: O(1); same checks as lookup.
    // CEP:EVIDENCE: cargo test -p civ-capability test_derive_full_space_never_escalates (exercises rights_of on every successful derive); Kani proof proof_handle_space_no_panic.
    #[inline]
    pub fn rights_of(&self, handle: Handle) -> Result<Rights, CapabilityError> {
        let (rights, _object) = self.lookup(handle)?;
        Ok(rights)
    }

    /// Number of live capabilities.
    // CEP:WHAT: Returns the count of allocated slots.
    // CEP:WHY: Resource accounting (design.md 9.1 authority audit) needs the live count without inspecting slots.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The counter is maintained by construction and proof proof_invariant_slots_consistent.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: Kani proof proof_invariant_slots_consistent.
    #[inline]
    pub const fn allocated_count(&self) -> u64 {
        self.allocated
    }

    /// Total slot capacity of the backing store.
    // CEP:WHAT: Returns the table's slot capacity.
    // CEP:WHY: Accounting and exhaustion tests need the capacity; deriving it from the backing store keeps one source of truth.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-capability test_allocated_count_consistency (asserts capacity in the sum invariant).
    #[inline]
    pub const fn capacity(&self) -> u64 {
        self.slots.len() as u64
    }

    /// Number of free slots.
    // CEP:WHAT: Returns the free-slot count implied by the accounting counter.
    // CEP:WHY: Allocation policy consumes the free count; deriving it avoids a second mutable counter needing separate proof.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor; the subtraction cannot underflow because the invariant allocated <= capacity holds by construction and proof.
    // CEP:ASSUMES: Invariant allocated_count <= capacity; enforced by construction and Kani proof proof_invariant_slots_consistent.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: Kani proof proof_invariant_slots_consistent.
    #[inline]
    pub const fn free_count(&self) -> u64 {
        self.slots.len() as u64 - self.allocated
    }

    /// Complete read-only state witness: accounting counter, free-list head,
    /// and the slot array.
    // CEP:WHAT: Returns the complete table state as a read-only snapshot (counter, free-head, slot slice).
    // CEP:WHY: The CEP-SMT-01 transactionality property compares S1 == S0 over every mutable field; integration tests sit outside the crate boundary and cannot read the crate-private fields, so one total read-only witness keeps the property checkable without exposing any mutation.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The witness is read-only; callers can compare but not mutate.
    // CEP:COST: O(1); one tuple of existing references.
    // CEP:EVIDENCE: cargo test -p civ-capability test_subtree_rejects_small_worklist, test_subtree_state_unchanged_on_error.
    #[inline]
    pub fn state(&self) -> (u64, Option<u32>, &[SlotEntry]) {
        (self.allocated, self.free_head, self.slots)
    }

    /// Popcount-style witness: counts allocated slots independently of the counter.
    // CEP:WHAT: Counts allocated slots by direct inspection, independent of the accounting counter.
    // CEP:WHY: Crate invariant consistency needs a second, differently-computed source of truth so counter drift is detectable corruption, not silent failure (standards 66.1).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(capacity); one occupancy test per slot.
    // CEP:EVIDENCE: Kani proof proof_invariant_slots_consistent; cargo test -p civ-capability test_allocated_count_consistency.
    // CEP:ID: CS-a06
    pub fn allocated_popcount(&self) -> u64 {
        let mut count = 0;
        let mut index = 0;
        while index < self.slots.len() {
            if self.slots[index].allocated {
                count += 1;
            }
            index += 1;
        }
        count
    }
}
