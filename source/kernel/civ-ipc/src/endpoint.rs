// CEP:FILE: source/kernel/civ-ipc/src/endpoint.rs
// CEP:WHAT: The generational endpoint model: EndpointId packing a u32 slot index and a u16 generation into one opaque u64 with reserved high bits, plus the EndpointRegistry over a caller-provided slot backing with create (vacancy scan, generation advance, mint), lookup (index, reserved-bit, state, and generation validation), and revoke (deactivation so outstanding identifiers fail closed).
// CEP:WHY: design.md 12.4 requires an IPC API whose endpoints are kernel-managed objects, and design.md 9.1 plus threat model TM-3 require endpoint handles to be unforgeable: an identifier is valid only while its slot index is in bounds, its reserved bits are zero, its slot is allocated under the exact live generation, and the slot is active, so forged, stale, and revoked values all fail closed with typed errors (the civ-proc Pid and civ-vfs descriptor pattern).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Every operation returns a typed IpcError; failed operations leave the backing array unchanged; no panic on any input (TM-2: identifiers are untrusted u64 values from malicious callers).
// CEP:ASSUMES: Generation counters are u16 and advance only on create-from-vacancy, so a slot re-created 65536 times wraps and can alias a pre-wrap identifier (the documented residual, mirroring civ-proc/civ-vfs); the registry is single-owner and not Sync/Send beyond the backing store's autotraits; cross-process transfer of endpoint identifiers is ticket CEP-151; the backing length is nonzero and below the u32 index ceiling (an empty backing is rejected with BackingTooSmall).
// CEP:COST: create is O(capacity) first-vacancy scan; lookup and revoke are O(1); all operations allocation-free.
// CEP:EVIDENCE: unit tests in source/kernel/civ-ipc/tests/ipc_tests.rs; Kani harness proof_endpoint_generation_isolation covers the full symbolic u64 identifier space against an independent classifier; proof_capability_gate_enforced covers lookup through the channel gate.
// CEP:SECURITY: This module is the endpoint integrity boundary (TM-3): identifiers are untrusted u64 values, resolution validates every encoded component, and revocation closes access for every outstanding identifier.
//! Generational endpoint identifiers and the slot registry.

use crate::error::IpcError;

/// Bit position of the u16 generation field inside the identifier.
///
/// The encoding: bits `0..32` hold the slot index, bits `32..48` hold
/// the live generation, and bits `48..64` are reserved zero. Any
/// identifier with nonzero reserved bits was never minted by a
/// registry and fails closed as `EndpointForged`.
// CEP:WHAT: The generation field's bit position in the identifier encoding.
// CEP:WHY: One named constant keeps the packing layout explicit at every encode/decode site instead of a scattered shift literal (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The encoding is fixed at this increment; changing it is a breaking IPC-ABI change.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: packing assertions in tests/ipc_tests.rs; decode cross-checks in proof_endpoint_generation_isolation.
pub const GENERATION_SHIFT: u32 = 32;

/// Isolation mask for the u16 generation bits of an identifier.
// CEP:WHAT: The generation field's isolation mask.
// CEP:WHY: The proof-side independent decoder and the accessor share one named mask so the encoding has a single definition.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Composed with GENERATION_SHIFT.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_endpoint_generation_isolation independent classifier.
pub const GENERATION_MASK: u64 = 0xFFFF_0000_0000;

/// Isolation mask for the u32 slot index bits of an identifier.
// CEP:WHAT: The slot index field's isolation mask.
// CEP:WHY: Bounds validation and the independent decoder share one named mask.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The low word of the encoding.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_endpoint_generation_isolation independent classifier.
pub const INDEX_MASK: u64 = 0xFFFF_FFFF;

/// Bit position of the reserved high bits of an identifier.
// CEP:WHAT: The reserved field's bit position.
// CEP:WHY: Nonzero reserved bits are the cheapest forged-identifier class; naming the position keeps the check self-describing.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The top sixteen bits of the encoding.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: reserved-bit rejection in tests/ipc_tests.rs and proof_endpoint_generation_isolation.
pub const RESERVED_SHIFT: u32 = 48;

/// Which end of a channel an endpoint authorizes.
///
/// A channel binds one `Send` endpoint and one `Receive` endpoint;
/// the gate in `gate.rs` requires the exact class on each end, so a
/// receive-capability token can never push and a send-capability
/// token can never pop (threat model TM-3).
// CEP:WHAT: The endpoint class discriminant (send or receive authority).
// CEP:WHY: design.md 9.1 capability validation: the class is the right an endpoint grants, and pairing one of each class at bind time is the channel's capability wiring.
// CEP:STATUS: complete
// CEP:FAILURE: none; data only.
// CEP:ASSUMES: Two classes at this increment; attenuation (a send-only view of a bidirectional endpoint) is ticket CEP-151.
// CEP:COST: Copy discriminant; no allocation.
// CEP:EVIDENCE: class pairing asserts in tests/ipc_tests.rs; class checks in proof_capability_gate_enforced.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EndpointClass {
    /// Authority to push messages into the channel's queue.
    Send,
    /// Authority to pop messages from the channel's queue.
    Receive,
}

/// Lifecycle state of one registry slot.
// CEP:WHAT: The slot lifecycle state discriminant.
// CEP:WHY: Revocation must be distinguishable from staleness (a revoked slot's outstanding identifiers fail with EndpointRevoked until reuse, then EndpointStale), which one state bit cannot express.
// CEP:STATUS: complete
// CEP:FAILURE: none; data only.
// CEP:ASSUMES: Internal to the registry; not part of the public API.
// CEP:COST: Copy discriminant.
// CEP:EVIDENCE: lifecycle transitions in tests/ipc_tests.rs; state classification in proof_endpoint_generation_isolation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum SlotState {
    /// Never allocated (or fully reset): any identifier here is forged.
    Vacant,
    /// Allocated and live under the slot's current generation.
    Active,
    /// Revoked and not yet reused: identifiers fail closed.
    Revoked,
}

/// One endpoint slot: lifecycle state, generation, class.
///
/// The slot is plain data so the caller backing array is inspectable
/// and copyable for state witnesses; fields stay `pub(crate)` so
/// state, generation, and class can only change through the checked
/// registry operations.
// CEP:WHAT: One endpoint slot holding lifecycle state, u16 generation, and class.
// CEP:WHY: The registry stores its authority state in caller memory; private fields keep the state from being forged outside the checked operations (TM-3).
// CEP:STATUS: complete
// CEP:FAILURE: none; data only.
// CEP:ASSUMES: Constructed via vacant() by the caller; only registry operations mutate it afterwards.
// CEP:COST: Four bytes of state, Copy, no drop glue.
// CEP:EVIDENCE: slot snapshots in tests/ipc_tests.rs and proof_endpoint_generation_isolation.
// CEP:SECURITY: Slot contents are the stored authority boundary; private fields prevent forgery of state, generation, or class outside the registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EndpointSlot {
    pub(crate) state: SlotState,
    pub(crate) generation: u16,
    pub(crate) class: EndpointClass,
}

impl EndpointSlot {
    /// The vacant slot: never minted, generation zero.
    ///
    /// Generation zero combined with the create-time advance means the
    /// all-zero raw identifier can never resolve to a live endpoint.
    // CEP:WHAT: Constructs the vacant slot state.
    // CEP:WHY: Caller backing arrays are built from the canonical empty state so the registry constructor starts from a known baseline.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total constructor.
    // CEP:ASSUMES: Zeroed caller memory is equivalent.
    // CEP:COST: O(1); three word writes.
    // CEP:EVIDENCE: every test and harness constructs backing arrays with vacant().
    #[inline]
    pub const fn vacant() -> Self {
        Self {
            state: SlotState::Vacant,
            generation: 0,
            class: EndpointClass::Send,
        }
    }
}

/// An opaque endpoint identifier: slot index, generation, reserved bits.
///
/// The type accepts any u64 by design (kernel boundaries deliver raw
/// words); validity is decided only at resolution time, which
/// validates the index, the reserved bits, the slot state, and the
/// generation. A `Copy` opaque token keeps the identifier
/// register-sized and unforgeable outside the registry (TM-3).
// CEP:WHAT: The opaque endpoint identifier packing index, generation, and reserved bits into one u64.
// CEP:WHY: design.md 9.1 capability representation: a generational opaque handle makes endpoint reuse fail closed exactly like capability and process handles; the packed form is the civ-proc/civ-vfs pattern.
// CEP:STATUS: complete
// CEP:FAILURE: none; the structure has no failure paths; resolution validates.
// CEP:ASSUMES: The u16 generation width bounds a slot to 65536 re-creations before wrap aliasing (documented residual).
// CEP:COST: O(1) pack/unpack; Copy with no drop glue.
// CEP:EVIDENCE: packing round-trips in tests/ipc_tests.rs; full-space decode in proof_endpoint_generation_isolation.
// CEP:SECURITY: Private field; identifiers are untrusted values until registry resolution says otherwise (TM-2, TM-3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct EndpointId(u64);

impl EndpointId {
    /// Packs a slot index and generation into an identifier.
    ///
    /// Reserved bits are zero by construction. Registry minting is the
    /// only sanctioned caller; other packed values simply resolve as
    /// forged or stale when used.
    // CEP:WHAT: Packs a slot index and u16 generation into the identifier encoding.
    // CEP:WHY: One constructor defines the encoding in one place; the registry's create is its sanctioned caller.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; any index/generation pair is encodable; resolution validates.
    // CEP:ASSUMES: Reserved bits are zero by construction.
    // CEP:COST: O(1); one shift and one or.
    // CEP:EVIDENCE: round-trip asserts in tests/ipc_tests.rs.
    #[inline]
    pub const fn pack(index: u32, generation: u16) -> Self {
        Self(((generation as u64) << GENERATION_SHIFT) | (index as u64))
    }

    /// Rebuilds an identifier from a raw u64 word.
    ///
    /// Every u64 is a legal carrier; resolution decides validity.
    // CEP:WHAT: Rebuilds an identifier from a raw u64.
    // CEP:WHY: Kernel boundaries (syscall arguments, IPC headers) deliver identifiers as raw words; one explicit unpacking constructor keeps the boundary visible.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over all u64.
    // CEP:ASSUMES: The value is untrusted (TM-2); no validation here.
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: forged-identifier scenarios in tests/ipc_tests.rs; symbolic raw words in the Kani harnesses.
    #[inline]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// The raw u64 word form.
    // CEP:WHAT: Returns the raw u64 identifier word.
    // CEP:WHY: Logging, persistence, and cross-process marshalling need the wire form; one accessor marks the boundary where the token becomes a raw value again.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: token comparisons in tests/ipc_tests.rs and proof_capability_gate_enforced.
    #[inline]
    pub const fn as_raw(self) -> u64 {
        self.0
    }

    /// The slot index component.
    // CEP:WHAT: Extracts the slot index component.
    // CEP:WHY: Resolution's bounds check needs the index; extraction here keeps the encoding defined in one place.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over all identifiers.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one mask.
    // CEP:EVIDENCE: index asserts in tests/ipc_tests.rs.
    #[inline]
    pub const fn index(self) -> u32 {
        (self.0 & INDEX_MASK) as u32
    }

    /// The generation component.
    // CEP:WHAT: Extracts the u16 generation component.
    // CEP:WHY: Resolution's staleness check compares this against the slot's live generation.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over all identifiers.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one mask and shift.
    // CEP:EVIDENCE: generation asserts in tests/ipc_tests.rs.
    #[inline]
    pub const fn generation(self) -> u16 {
        ((self.0 & GENERATION_MASK) >> GENERATION_SHIFT) as u16
    }

    /// The reserved high bits (zero on every minted identifier).
    // CEP:WHAT: Extracts the reserved high-bits component.
    // CEP:WHY: A nonzero value is the forged class that never touches the backing array; the named accessor keeps the check legible.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over all identifiers.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one shift.
    // CEP:EVIDENCE: reserved-bit rejection in tests/ipc_tests.rs and proof_endpoint_generation_isolation.
    #[inline]
    pub const fn reserved(self) -> u16 {
        (self.0 >> RESERVED_SHIFT) as u16
    }
}

/// The endpoint registry over a caller-provided slot backing array.
///
/// Minting, resolution, and revocation are the only ways an
/// identifier becomes or stops being valid. The registry holds no
/// allocation: the caller owns the backing array, one registry at a
/// time (enforced by the `&mut` borrow).
// CEP:WHAT: The endpoint registry over a caller slot backing array.
// CEP:WHY: design.md 12.4 endpoints are kernel-managed; the registry is the minting and revocation authority that makes identifiers unforgeable-by-guessing (TM-3) while staying allocation-free (the kernel model's caller-backing discipline).
// CEP:STATUS: complete
// CEP:FAILURE: Typed errors only: BackingTooSmall for an empty backing, RegistryFull when no vacant-or-revoked slot exists, and the forged/stale/revoked classes from lookup; failed operations mutate nothing.
// CEP:ASSUMES: Single owner at a time via the mutable borrow; generation wrap after 65536 re-creations of one slot is the documented residual; cross-process identifier transfer is ticket CEP-151.
// CEP:COST: create O(capacity) scan; lookup and revoke O(1); all allocation-free.
// CEP:EVIDENCE: tests/ipc_tests.rs; proof_endpoint_generation_isolation (full symbolic u64 space); proof_capability_gate_enforced (lookup through the gate).
// CEP:SECURITY: The registry is the mint authority (TM-3): identifiers are untrusted inputs at every operation, resolution validates all components, and revocation closes every outstanding identifier.
#[derive(Debug)]
pub struct EndpointRegistry<'a> {
    pub(crate) slots: &'a mut [EndpointSlot],
}

impl<'a> EndpointRegistry<'a> {
    /// Builds a registry over a caller backing array.
    ///
    /// The array must be nonzero-length; the caller keeps ownership
    /// and the registry borrows it exclusively for its lifetime.
    // CEP:WHAT: Constructs the registry over a caller-provided slot backing array.
    // CEP:WHY: The kernel model stores authority state in caller memory; the nonzero requirement is the capacity floor (an empty registry could never mint, and failing closed at construction beats failing on every create).
    // CEP:STATUS: complete
    // CEP:FAILURE: BackingTooSmall for a zero-length backing; no state is written.
    // CEP:ASSUMES: The backing is caller-trusted kernel memory; slot contents are unconstrained and validated per operation (vacant() is the canonical start).
    // CEP:COST: O(1); one length check.
    // CEP:EVIDENCE: test_registry_rejects_empty_backing.
    #[inline]
    pub fn new(backing: &'a mut [EndpointSlot]) -> Result<Self, IpcError> {
        if backing.is_empty() {
            return Err(IpcError::BackingTooSmall);
        }
        Ok(Self { slots: backing })
    }

    /// The number of slots in the backing array.
    // CEP:WHAT: Returns the registry capacity in slots.
    // CEP:WHY: Capacity accounting lets callers size backings and detect RegistryFull conditions before minting.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: capacity asserts in tests/ipc_tests.rs.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// Mints a new endpoint of the requested class.
    ///
    /// The scan takes the first vacant or revoked slot, advances that
    /// slot's generation, marks it active, and returns the packed
    /// identifier. Advancing on every mint means the first mint of a
    /// fresh slot yields generation one, so the all-zero raw word can
    /// never resolve.
    // CEP:ID: CS-d281
    // CEP:WHAT: Mints an endpoint by claiming the first vacant-or-revoked slot, advancing its generation, and packing the identifier.
    // CEP:WHY: design.md 12.4 endpoint objects and design.md 9.1 capability allocation: minting is the only origin of valid identifiers, and the generation advance is what makes reuse of a revoked slot fail closed for that slot's earlier identifiers (TM-3 unforgeability).
    // CEP:STATUS: complete
    // CEP:FAILURE: RegistryFull when no slot is vacant or revoked; the backing array is unchanged on that path.
    // CEP:ASSUMES: The u16 generation wraps after 65536 re-creations of one slot (documented residual, aliasing a pre-wrap identifier); the first-fit scan is deterministic in slot order.
    // CEP:COST: O(capacity) scan plus O(1) mint; no allocation, no locks.
    // CEP:EVIDENCE: test_registry_full_after_capacity, test_lookup_stale_after_slot_reuse; proof_endpoint_generation_isolation.
    // CEP:SECURITY: The class argument becomes the slot's stored authority; a malicious caller cannot mint into an active slot or choose a generation (both are registry-internal).
    pub fn create(&mut self, class: EndpointClass) -> Result<EndpointId, IpcError> {
        for (index, slot) in self.slots.iter_mut().enumerate() {
            if matches!(slot.state, SlotState::Vacant | SlotState::Revoked) {
                slot.generation = slot.generation.wrapping_add(1);
                slot.state = SlotState::Active;
                slot.class = class;
                let index_word = index as u32;
                return Ok(EndpointId::pack(index_word, slot.generation));
            }
        }
        Err(IpcError::RegistryFull)
    }

    /// Resolves an identifier to the live endpoint's class.
    ///
    /// Resolution is the fail-closed boundary: the reserved bits must
    /// be zero, the index must be in bounds, the slot must be
    /// allocated (vacant slots answer `EndpointForged`), a revoked
    /// slot answers `EndpointRevoked`, and an active slot answers the
    /// class only when the identifier's generation equals the slot's
    /// live generation (`EndpointStale` otherwise).
    // CEP:ID: CS-d282
    // CEP:WHAT: Resolves an untrusted identifier to the live endpoint's class, validating reserved bits, index bounds, slot state, and generation.
    // CEP:WHY: design.md 9.1 capability validation and TM-3: every use of an endpoint capability must validate the packed index and generation against the slot's live state, so forged, stale, and revoked values fail closed instead of authorizing a transfer.
    // CEP:STATUS: complete
    // CEP:FAILURE: EndpointForged (nonzero reserved bits, out-of-bounds index, or vacant slot), EndpointRevoked (revoked slot), EndpointStale (generation mismatch); the registry is not mutated on any path.
    // CEP:ASSUMES: The identifier is an arbitrary u64 (TM-2); the slot's live generation is registry-internal.
    // CEP:COST: O(1); one reserved-bits test, one bounds test, one state match, one generation compare.
    // CEP:EVIDENCE: test_lookup_forged_when_index_reserved_or_vacant, test_lookup_stale_after_slot_reuse, test_revoked_endpoint_fails_closed; proof_endpoint_generation_isolation (full symbolic u64 space against an independent classifier).
    // CEP:SECURITY: Untrusted-input handler (TM-2, TM-3): no panic over the full u64 space and no state disclosure beyond the class of a validated endpoint.
    pub fn lookup(&self, id: EndpointId) -> Result<EndpointClass, IpcError> {
        let index = id.index() as usize;
        if id.reserved() != 0 || index >= self.slots.len() {
            return Err(IpcError::EndpointForged);
        }
        let slot = &self.slots[index];
        match slot.state {
            SlotState::Vacant => Err(IpcError::EndpointForged),
            SlotState::Revoked => Err(IpcError::EndpointRevoked),
            SlotState::Active => {
                if slot.generation == id.generation() {
                    Ok(slot.class)
                } else {
                    Err(IpcError::EndpointStale)
                }
            }
        }
    }

    /// Revokes a live endpoint.
    ///
    /// The identifier must resolve first (forged, stale, and already
    /// revoked values are rejected), then the slot deactivates. Every
    /// outstanding identifier for the endpoint fails closed as
    /// `EndpointRevoked` until the slot is re-minted under an
    /// advanced generation, after which they fail as `EndpointStale`.
    // CEP:ID: CS-d283
    // CEP:WHAT: Revokes a live endpoint after full identifier validation, deactivating the slot so outstanding identifiers fail closed.
    // CEP:WHY: design.md 9.1 capability revocation: endpoint teardown (process exit, channel close) must deny every outstanding capability immediately, and the revoke path must itself validate the identifier so a malicious caller cannot revoke another principal's endpoint (TM-2).
    // CEP:STATUS: complete
    // CEP:FAILURE: The lookup's exact forged/stale/revoked errors propagate; a failed revoke mutates nothing; revoking an already-revoked endpoint fails closed as EndpointRevoked.
    // CEP:ASSUMES: Re-minting after revocation advances the generation (create does that), turning revoked-class rejections into stale-class ones.
    // CEP:COST: O(1); one resolution plus one state write.
    // CEP:EVIDENCE: test_revoked_endpoint_fails_closed, test_recv_denied_with_revoked_endpoint; proof_endpoint_generation_isolation (revoke invalidates outstanding identifiers), proof_capability_gate_enforced (revoked send token denies at the gate).
    // CEP:SECURITY: Revocation is the containment mechanism (TM-3, TM-2): denial is total and immediate for every holder of the endpoint capability.
    pub fn revoke(&mut self, id: EndpointId) -> Result<(), IpcError> {
        self.lookup(id)?;
        let index = id.index() as usize;
        self.slots[index].state = SlotState::Revoked;
        Ok(())
    }
}
