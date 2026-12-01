// CEP:FILE: source/kernel/civ-intr/src/table.rs
// CEP:WHAT: The interrupt line table over caller-provided backing: generational line identifiers with fail-closed resolution, registration (specific vector claim or lowest-free allocation, transactional on every refusal), unregister (vector release, slot release, generation bump), the raise path (masked-drop accounting, deferred enqueue, storm verdict), lifecycle/masking/affinity/nesting/window operations, and deferred-ring delegation.
// CEP:WHY: design.md 3.6 requires interrupt routing, registration, masking, acknowledgment accounting, nesting, affinity, deferred work, statistics, and storm detection behind one subsystem boundary; one table with typed identifiers and fail-closed resolution is that boundary, and every untrusted identifier, vector, mask, and token fails closed at it.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Every operation returns a typed IntrError instead of panicking; failed operations leave the table, the vector bitmap, and the deferred ring byte-identical; registration reverts a claimed vector on any later refusal; no allocation, no I/O, no real IDT/APIC/IO-APIC access (ticket CEP-110), no real handler dispatch (ticket CEP-111).
// CEP:ASSUMES: The table exclusively owns its slot backing, deferred backing, and vector allocator for its lifetime (enforced by the mutable borrows); slot counts fit u32 (the identifier-encoding ceiling, validated at construction); generations are u32 and advance only on unregister, so 2^32 unregisters of one slot wrap its generation and can alias a pre-wrap generation-zero identifier (the recorded residual, mirroring the civ-proc generation contract); the free list covers exactly the unallocated slots.
// CEP:COST: register O(1) plus the vector claim; unregister, lookup, raise, and every wrapper O(1) after the O(1) resolution; drain_deferred O(items taken); all allocation-free.
// CEP:EVIDENCE: unit tests test_table_registration_paths, test_line_id_fail_closed_generation, test_affinity_mask_intent, test_deferred_work_ring, and test_statistics_accounting in source/kernel/civ-intr/tests/intr_tests.rs; Kani harnesses proof_line_id_fail_closed and proof_deferred_drain_fifo in src/proofs.rs.
// CEP:SECURITY: The table is the interrupt subsystem's fail-closed boundary (design.md 3.6); identifiers, vectors, affinity masks, and handler tokens are untrusted inputs, and every forged or stale identifier is classified with a typed error before any state is touched.

//! The interrupt line table (design.md 3.6).
//!
//! The table owns three caller-provided stores: the slot backing
//! (`[LineEntry]`), the deferred work ring backing (`[DeferredItem]`),
//! and the vector allocator (which itself borrows the 256-bit vector
//! bitmap). A [`LineId`] packs a slot index and a generation; the
//! generation advances on unregister so every outstanding identifier for
//! a released line fails closed at resolution.
//!
//! # Resolution contract
//!
//! Every identifier-taking method resolves through one checked path:
//! slot index in range ([`IntrError::LineIdInvalid`]), slot allocated
//! ([`IntrError::LineIdEmpty`]), generation match
//! ([`IntrError::StaleLineId`]). Any u64 identifier either resolves
//! exactly or fails closed with one of those three errors (Kani harness
//! `proof_line_id_fail_closed`).

use crate::deferred::{DeferredItem, DeferredQueue};
use crate::error::IntrError;
use crate::line::{IrqLine, LineConfig, RaiseOutcome};
use crate::stats::LineStats;
use crate::vector::VectorAllocator;

/// The slot-count ceiling imposed by the u32 slot field of the identifier encoding.
const SLOT_CEILING: usize = u32::MAX as usize;

/// The generation advance applied on unregister.
const GENERATION_STEP: u32 = 1;

/// The bit offset of the generation in the identifier encoding.
const GENERATION_SHIFT: u32 = 32;

/// The generation of a freshly initialized slot.
const GENERATION_START: u32 = 0;

/// A line identifier: slot index in the low 32 bits, generation in the high 32.
// CEP:WHAT: The generational line identifier encoding.
// CEP:WHY: design.md 3.6 line registration and release need identifiers that survive slot reuse without aliasing; packing slot plus generation in one u64 mirrors the proven civ-proc identifier contract.
// CEP:STATUS: complete
// CEP:FAILURE: none; the encoding is total over u64.
// CEP:ASSUMES: Slot counts fit u32; generations are u32 and wrap after 2^32 unregisters of one slot (the recorded residual).
// CEP:COST: O(1) pack, unpack, and comparisons.
// CEP:EVIDENCE: unit test test_line_id_fail_closed_generation; Kani harness proof_line_id_fail_closed.
// CEP:SECURITY: Forged identifiers fail closed at resolution; the encoding leaks no table internals.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct LineId(u64);

impl LineId {
    /// Packs a slot index and generation into one identifier.
    // CEP:WHAT: Packs slot and generation into the u64 identifier.
    // CEP:WHY: One encoding definition point keeps pack/unpack exactly inverse.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total for slot and generation within u32.
    // CEP:ASSUMES: Slot and generation fit u32.
    // CEP:COST: O(1); one shift and one or.
    // CEP:EVIDENCE: unit test test_line_id_fail_closed_generation.
    // CEP:SECURITY: The packing is public and forgeable by design; resolution is the fail-closed gate.
    #[inline]
    pub const fn pack(slot: u32, generation: u32) -> Self {
        Self((generation as u64) << GENERATION_SHIFT | slot as u64)
    }

    /// Wraps a raw u64 value as an identifier.
    // CEP:WHAT: Wraps an untrusted raw u64 as an identifier.
    // CEP:WHY: Identifiers cross kernel boundaries as raw values; the explicit conversion marks the untrusted entry point.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: The raw value is untrusted.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_line_id_fail_closed_generation; Kani harness proof_line_id_fail_closed.
    // CEP:SECURITY: from_raw grants no authority; resolution classifies the value.
    #[inline]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// The raw u64 identifier value.
    // CEP:WHAT: Returns the raw identifier value.
    // CEP:WHY: Boundaries that pass identifiers as raw values need the explicit conversion.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_line_id_fail_closed_generation.
    // CEP:SECURITY: Leaks the identifier value only.
    #[inline]
    pub const fn as_raw(self) -> u64 {
        self.0
    }

    /// The slot index component.
    // CEP:WHAT: Extracts the slot index.
    // CEP:WHY: The resolution bounds check consumes the index; one definition point keeps the encoding consistent.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one cast (truncating by encoding, exact for packed values).
    // CEP:EVIDENCE: unit test test_line_id_fail_closed_generation.
    // CEP:SECURITY: The index is validated at resolution before any use.
    #[inline]
    pub const fn slot_index(self) -> u32 {
        self.0 as u32
    }

    /// The generation component.
    // CEP:WHAT: Extracts the generation.
    // CEP:WHY: The resolution staleness check compares this against the slot's live generation.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one shift and one cast.
    // CEP:EVIDENCE: unit test test_line_id_fail_closed_generation; Kani harness proof_line_id_fail_closed.
    // CEP:SECURITY: The generation is the staleness authority; mismatch fails closed.
    #[inline]
    pub const fn generation(self) -> u32 {
        (self.0 >> GENERATION_SHIFT) as u32
    }
}

/// One table slot: the line state, its generation, occupancy, and free-list link.
// CEP:WHAT: The slot record: line, generation, allocated flag, and intrusive free-list link.
// CEP:WHY: The table needs per-slot lifecycle state and an O(1) free-list pop/push; the flat record keeps the slot Copy-sized for backing initialization.
// CEP:STATUS: complete
// CEP:FAILURE: none; inert record.
// CEP:ASSUMES: next_free is meaningful only while the slot is unallocated.
// CEP:COST: O(1) access.
// CEP:EVIDENCE: unit tests test_table_registration_paths and test_line_id_fail_closed_generation.
// CEP:SECURITY: The allocated flag plus the generation are the resolution authority's data.
#[derive(Copy, Clone, Debug)]
pub struct LineEntry {
    /// The line state (inert while the slot is unallocated).
    pub(crate) line: IrqLine,
    /// The slot's current generation; compared against identifiers at resolution.
    pub(crate) generation: u32,
    /// True while the slot holds a registered line.
    pub(crate) allocated: bool,
    /// The intrusive free-list link to the next free slot.
    pub(crate) next_free: Option<u32>,
}

impl LineEntry {
    /// An unallocated slot with a zeroed line, ready for backing initialization.
    // CEP:WHAT: Produces the unallocated slot initializer.
    // CEP:WHY: Caller-provided slot memory needs one inert initializer; the zeroed line guarantees a resolved-but-empty slot is structurally invalid.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: Used only for backing initialization; the constructor rewrites every slot anyway.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit tests across the matrix.
    // CEP:SECURITY: The zero token and mask fail closed if the slot is ever mis-resolved.
    pub fn empty() -> Self {
        Self {
            line: IrqLine::empty(),
            generation: GENERATION_START,
            allocated: false,
            next_free: None,
        }
    }
}

/// The interrupt line table over caller-provided backing.
///
/// The `'a` lifetime covers the slot and deferred backings; the `'v`
/// lifetime covers the vector allocator's bitmap, which the caller may
/// have owned since before the table existed (pre-allocated vectors).
// CEP:WHAT: The table state: slot backing, deferred ring, vector allocator, and the intrusive free-list head, over two independent backing lifetimes.
// CEP:WHY: design.md 3.6 composes vector allocation, line lifecycle, deferred work, and statistics into one subsystem; owning the stores behind one struct makes the table that single-gated boundary, and the separate allocator lifetime lets a caller pre-claim vectors before constructing the table (MSI/MSI-X table setup order, design.md 1.2).
// CEP:STATUS: complete
// CEP:FAILURE: Construction validates the backings; every operation is typed and transactional.
// CEP:ASSUMES: Single-owner access; the backings are exclusively borrowed for the table's lifetime.
// CEP:COST: O(1) per operation after resolution; drain_deferred O(items taken).
// CEP:EVIDENCE: unit tests across tests/intr_tests.rs; Kani harnesses proof_line_id_fail_closed and proof_deferred_drain_fifo.
// CEP:SECURITY: The table is the fail-closed boundary for every untrusted identifier, vector, mask, and token.
#[derive(Debug)]
pub struct IrqTable<'a, 'v> {
    /// The slot backing.
    pub(crate) slots: &'a mut [LineEntry],
    /// The deferred work ring.
    pub(crate) deferred: DeferredQueue<'a>,
    /// The vector allocator.
    pub(crate) vectors: &'a mut VectorAllocator<'v>,
    /// The intrusive free-list head.
    pub(crate) free_head: Option<u32>,
}

impl<'a, 'v> IrqTable<'a, 'v> {
    /// Validates the backings, clears every slot, and builds the free list.
    ///
    /// Zero-length slot backing, backing longer than the u32 identifier
    /// ceiling, and zero-length deferred backing are refused with
    /// [`IntrError::InvalidArgument`]; no slot is written on any refusal
    /// path.
    // CEP:WHAT: Constructs the table over the three caller-provided stores.
    // CEP:WHY: All structural validation happens once here so later operations rely on a proven-valid state; the fused clear-and-chain pass discharges the no-phantom-line obligation for caller-supplied memory.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidArgument for an empty slot backing, an oversized slot backing, or an empty deferred backing; nothing is written on the error paths.
    // CEP:ASSUMES: The caller owns all three stores exclusively for the table's lifetime (enforced by the mutable borrows).
    // CEP:COST: O(slots) for the one-time initialization and free-chain pass; O(1) validation.
    // CEP:EVIDENCE: unit test test_deferred_work_ring (zero-length deferred refusal) and test_table_registration_paths.
    // CEP:SECURITY: Backing contents are untrusted; no uninitialized slot can surface as a live line.
    pub fn new(
        lines: &'a mut [LineEntry],
        deferred: &'a mut [DeferredItem],
        vectors: &'a mut VectorAllocator<'v>,
    ) -> Result<Self, IntrError> {
        if lines.is_empty() || lines.len() > SLOT_CEILING {
            return Err(IntrError::InvalidArgument);
        }
        let ring = DeferredQueue::new(deferred)?;
        let head = Self::build_free_list(lines);
        Ok(Self {
            slots: lines,
            deferred: ring,
            vectors,
            free_head: head,
        })
    }

    /// Registers one line from a configuration.
    ///
    /// The vector is claimed from the allocator (the configuration's
    /// specific vector, or the lowest free one); the configuration is
    /// validated (nonzero handler token, nonzero affinity mask); a free
    /// slot is populated and its identifier returned. Every refusal path
    /// releases the claimed vector, so the vector space, the slot table,
    /// and the deferred ring are byte-identical after a failed
    /// registration.
    // CEP:ID: CS-a94
    // CEP:WHAT: Registers one line: claims the vector, validates the configuration, populates a free slot, and returns the generational identifier; every refusal reverts the claim.
    // CEP:WHY: design.md 3.6 interrupt registration and routing: MSI/MSI-X sources (design.md 1.2) and internal kernel lines enter the subsystem here, and the transactional claim-and-revert keeps the shared vector space free of leaks when a registration is refused mid-way (a leaked claim would starve the allocator silently).
    // CEP:STATUS: complete
    // CEP:FAILURE: VectorReserved/VectorInUse for specific reserved or taken vectors, VectorExhausted when no vector is free, InvalidArgument for a zero handler token or zero affinity mask, TableFull when no slot is free; every path leaves the table byte-identical.
    // CEP:ASSUMES: The configuration fields are untrusted; the vector claim happens before the line validation so the revert path is the single unwind point.
    // CEP:COST: O(1); one vector claim, one line construction, one free-list pop, six field writes.
    // CEP:EVIDENCE: unit test test_table_registration_paths; Kani harnesses proof_line_id_fail_closed and proof_deferred_drain_fifo.
    // CEP:SECURITY: Untrusted configuration fails closed; the revert path prevents vector-space leaks.
    pub fn register(&mut self, config: LineConfig) -> Result<LineId, IntrError> {
        let vector = self.claim_vector(config.vector)?;
        let line = match IrqLine::new(
            vector,
            config.handler_token,
            config.affinity,
            config.deferred,
        ) {
            Ok(line) => line,
            Err(error) => return Err(self.revert_claim(vector, error)),
        };
        let index = match self.pop_free_slot() {
            Some(index) => index,
            None => return Err(self.revert_claim(vector, IntrError::TableFull)),
        };
        let slot = &mut self.slots[index as usize];
        slot.line = line;
        slot.allocated = true;
        Ok(LineId::pack(index, slot.generation))
    }

    /// Unregisters one line: the identifier never resolves again.
    ///
    /// The line's vector is released back to the allocator, the slot is
    /// scrubbed and freed, and the slot's generation advances, so every
    /// outstanding identifier for the line (including drained deferred
    /// items that carry it) fails closed at resolution.
    // CEP:ID: CS-a95
    // CEP:WHAT: Unregisters a line: resolves the identifier, releases the vector, scrubs and frees the slot, bumps the generation, and returns the released vector.
    // CEP:WHY: design.md 3.6 line release must return the vector to the shared space (MSI/MSI-X reconfiguration, design.md 1.2) and must close the identifier; the generation bump is the mechanism that makes unregister-then-use fail closed, mirroring the civ-proc destroy contract.
    // CEP:STATUS: complete
    // CEP:FAILURE: LineIdInvalid, LineIdEmpty, or StaleLineId exactly as the resolution classifies (a retired identifier classifies as StaleLineId because the slot's generation advanced past it); a vector-release failure propagates with the slot untouched.
    // CEP:ASSUMES: The identifier is untrusted; the released vector was claimed through the table's allocator (the release is total for registered lines).
    // CEP:COST: O(1); three resolution checks, one vector release, one generation advance, one free-list push.
    // CEP:EVIDENCE: unit test test_line_id_fail_closed_generation; Kani harness proof_line_id_fail_closed.
    // CEP:SECURITY: Destroy-closes-access: after unregister succeeds the same identifier never resolves again (within the u32 generation residual).
    pub fn unregister(&mut self, id: LineId) -> Result<u8, IntrError> {
        let index = self.resolve(id)?;
        let vector = self.slots[index].line.vector;
        self.vectors.free(vector)?;
        let slot = &mut self.slots[index];
        slot.generation = slot.generation.wrapping_add(GENERATION_STEP);
        slot.allocated = false;
        slot.line = IrqLine::empty();
        slot.next_free = self.free_head;
        self.free_head = Some(id.slot_index());
        Ok(vector)
    }

    /// Raises one event on a line.
    ///
    /// Delivery requires the line to be Enabled and unmasked; a
    /// suppressed event (masked or not enabled) is counted as a masked
    /// drop and returns [`RaiseOutcome::Masked`]. A delivered event on a
    /// deferred line enqueues `(line, work)` into the deferred ring
    /// before any accounting, so a full ring refuses the whole raise with
    /// [`IntrError::DeferredFull`] and nothing changes. A delivered event
    /// increments the window and total counters and returns
    /// [`RaiseOutcome::Stormed`] when the storm verdict trips.
    // CEP:ID: CS-a96
    // CEP:WHAT: The event path: resolves the identifier, classifies delivery (masked drop or delivered), enqueues deferred work before accounting for transactional exhaustion, records the delivery, and reports the storm verdict.
    // CEP:WHY: design.md 3.6 interrupt acknowledgment, masking, deferred work, statistics, and storm detection meet on this one path; the ordering (enqueue before accounting) is what makes the capacity exhaustion transactional, and the drop counter makes suppression observable instead of silent.
    // CEP:STATUS: complete
    // CEP:FAILURE: LineIdInvalid, LineIdEmpty, or StaleLineId exactly as the resolution classifies, DeferredFull when a deferred raise meets a full ring (no accounting, no enqueue); every path is total and panic-free.
    // CEP:ASSUMES: The identifier and work token are untrusted; the real handler dispatch is ticket CEP-111 (the model accounts and classifies only).
    // CEP:COST: O(1); resolution, classification, at most one ring enqueue, two saturating adds, one verdict comparison.
    // CEP:EVIDENCE: unit tests test_storm_detection_window, test_affinity_mask_intent, test_deferred_work_ring, and test_statistics_accounting; Kani harnesses proof_deferred_drain_fifo and proof_line_id_fail_closed.
    // CEP:SECURITY: Suppression is counted, never silent; exhaustion is typed, never a drop.
    pub fn raise(&mut self, id: LineId, work: u64) -> Result<RaiseOutcome, IntrError> {
        let index = self.resolve(id)?;
        let line = &mut self.slots[index].line;
        if !line.enabled || line.masked {
            line.record_masked_drop();
            return Ok(RaiseOutcome::Masked);
        }
        if line.deferred {
            self.deferred.enqueue(DeferredItem { line: id, work })?;
        }
        line.record_delivery();
        if line.storm() {
            return Ok(RaiseOutcome::Stormed);
        }
        Ok(RaiseOutcome::Delivered)
    }

    /// The identity, lifecycle, and statistics snapshot of one live line.
    // CEP:ID: CS-a97
    // CEP:WHAT: Resolves an identifier and returns the read-only statistics snapshot of the line.
    // CEP:WHY: design.md 3.6 interrupt statistics and affinity need one read-only surface; a Copy snapshot behind the fail-closed resolution keeps the accounting impossible to mutate and the identity impossible to reach without a valid identifier.
    // CEP:STATUS: complete
    // CEP:FAILURE: LineIdInvalid, LineIdEmpty, or StaleLineId exactly as the resolution classifies; no other outcome exists for any u64 identifier.
    // CEP:ASSUMES: The identifier is untrusted; the snapshot is a pure copy.
    // CEP:COST: O(1); resolution plus one Copy-sized build.
    // CEP:EVIDENCE: unit tests test_statistics_accounting, test_storm_detection_window, and test_affinity_mask_intent; Kani harness proof_line_id_fail_closed.
    // CEP:SECURITY: Identifier forgery resistance: any u64 either resolves correctly or fails closed.
    pub fn lookup(&self, id: LineId) -> Result<LineStats, IntrError> {
        let index = self.resolve(id)?;
        let line = &self.slots[index].line;
        Ok(LineStats::of(line))
    }

    /// Moves the line from Disabled to Enabled (refuses double enable).
    // CEP:WHAT: Applies enable through the fail-closed resolution.
    // CEP:WHY: The lifecycle authority stays on the line; the table only resolves the identifier first so an untrusted id cannot reach a slot without classification.
    // CEP:STATUS: complete
    // CEP:FAILURE: The resolution errors, or IllegalTransition from the line state machine; state unchanged on every error path.
    // CEP:ASSUMES: The identifier is untrusted.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_line_lifecycle_and_nesting.
    // CEP:SECURITY: Untrusted identifiers fail closed before the transition.
    pub fn enable(&mut self, id: LineId) -> Result<(), IntrError> {
        let index = self.resolve(id)?;
        self.slots[index].line.enable()
    }

    /// Moves the line from Enabled back to Disabled (refuses double disable).
    // CEP:WHAT: Applies disable through the fail-closed resolution.
    // CEP:WHY: The reverse lifecycle edge through the same single resolution path.
    // CEP:STATUS: complete
    // CEP:FAILURE: The resolution errors, or IllegalTransition from the line state machine; state unchanged on every error path.
    // CEP:ASSUMES: The identifier is untrusted.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_line_lifecycle_and_nesting.
    // CEP:SECURITY: Untrusted identifiers fail closed before the transition.
    pub fn disable(&mut self, id: LineId) -> Result<(), IntrError> {
        let index = self.resolve(id)?;
        self.slots[index].line.disable()
    }

    /// Records the masking intent for one line; the APIC mask bit is ticket CEP-110.
    // CEP:WHAT: Sets the recorded masking intent through the fail-closed resolution.
    // CEP:WHY: design.md 3.6 interrupt masking as recorded intent: the model decides delivery suppression and accounting, the port programs the hardware.
    // CEP:STATUS: complete
    // CEP:FAILURE: The resolution errors only; the intent write is total.
    // CEP:ASSUMES: The identifier is untrusted; the port applies the real APIC masking.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_affinity_mask_intent.
    // CEP:SECURITY: Untrusted identifiers fail closed before the intent write.
    pub fn mask(&mut self, id: LineId) -> Result<(), IntrError> {
        let index = self.resolve(id)?;
        self.slots[index].line.set_masked(true);
        Ok(())
    }

    /// Clears the recorded masking intent for one line.
    // CEP:WHAT: Clears the recorded masking intent through the fail-closed resolution.
    // CEP:WHY: The symmetric unmask edge of the intent model.
    // CEP:STATUS: complete
    // CEP:FAILURE: The resolution errors only; the intent write is total.
    // CEP:ASSUMES: The identifier is untrusted.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_affinity_mask_intent.
    // CEP:SECURITY: Untrusted identifiers fail closed before the intent write.
    pub fn unmask(&mut self, id: LineId) -> Result<(), IntrError> {
        let index = self.resolve(id)?;
        self.slots[index].line.set_masked(false);
        Ok(())
    }

    /// Re-routes one line to a new nonzero affinity mask.
    // CEP:WHAT: Validates the mask and stores it through the fail-closed resolution.
    // CEP:WHY: design.md 3.6 interrupt affinity; a zero mask routes to no CPU and is the one invalid value, refused here rather than at the hardware.
    // CEP:STATUS: complete
    // CEP:FAILURE: The resolution errors, or InvalidArgument for a zero mask; routing unchanged on every error path.
    // CEP:ASSUMES: The identifier and mask are untrusted.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_affinity_mask_intent.
    // CEP:SECURITY: Untrusted mask input fails closed.
    pub fn set_affinity(&mut self, id: LineId, affinity: u64) -> Result<(), IntrError> {
        let index = self.resolve(id)?;
        self.slots[index].line.set_affinity(affinity)
    }

    /// Enters one nesting level on the line (refused at the bound).
    // CEP:WHAT: Applies the nesting enter through the fail-closed resolution.
    // CEP:WHY: design.md 3.6 interrupt nesting is bounded per line; the table exposes the line's bound with identifier validation so the dispatch port (ticket CEP-111) cannot bypass resolution.
    // CEP:STATUS: complete
    // CEP:FAILURE: The resolution errors, or NestingOverflow at the bound; depth unchanged on every error path.
    // CEP:ASSUMES: The identifier is untrusted.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_line_lifecycle_and_nesting; Kani harness proof_nesting_bound.
    // CEP:SECURITY: The bound cannot be bypassed through the table.
    pub fn enter_nesting(&mut self, id: LineId) -> Result<(), IntrError> {
        let index = self.resolve(id)?;
        self.slots[index].line.enter()
    }

    /// Leaves one nesting level on the line (refused at the floor).
    // CEP:WHAT: Applies the nesting leave through the fail-closed resolution.
    // CEP:WHY: The floor refusal keeps the enter/leave pairing observable; the table resolves first.
    // CEP:STATUS: complete
    // CEP:FAILURE: The resolution errors, or IllegalTransition at the floor; depth unchanged on every error path.
    // CEP:ASSUMES: The identifier is untrusted.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_line_lifecycle_and_nesting; Kani harness proof_nesting_bound.
    // CEP:SECURITY: The floor cannot be bypassed through the table.
    pub fn leave_nesting(&mut self, id: LineId) -> Result<(), IntrError> {
        let index = self.resolve(id)?;
        self.slots[index].line.leave()
    }

    /// Closes the line's measurement window and counts it.
    // CEP:WHAT: Applies the window advance through the fail-closed resolution.
    // CEP:WHY: design.md 3.6 storm detection over caller-advanced windows; the timer cadence is the port's scope, the reset semantics are here.
    // CEP:STATUS: complete
    // CEP:FAILURE: The resolution errors only; the reset is total.
    // CEP:ASSUMES: The identifier is untrusted; the caller advances at a fixed cadence.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_storm_detection_window.
    // CEP:SECURITY: Untrusted identifiers fail closed before the reset.
    pub fn advance_window(&mut self, id: LineId) -> Result<(), IntrError> {
        let index = self.resolve(id)?;
        self.slots[index].line.advance_window();
        Ok(())
    }

    /// The deferred ring occupancy.
    // CEP:WHAT: Reports the number of queued deferred items.
    // CEP:WHY: The drain contract and the exhaustion assertions are stated against the occupancy; the delegation keeps the ring the single owner of its counter.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: The ring counter is maintained by enqueue and drain only.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_deferred_work_ring.
    // CEP:SECURITY: Leaks the occupancy only.
    pub fn deferred_len(&self) -> usize {
        self.deferred.len()
    }

    /// Drains up to the sink's capacity of deferred items, FIFO, and returns the count.
    // CEP:WHAT: Delegates the bounded FIFO drain to the ring.
    // CEP:WHY: design.md 3.6 deferred interrupt work dispatch in bounded batches; the sink bounds the batch and the ring preserves the order of the tail.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total. The taken count is at most the sink length.
    // CEP:ASSUMES: The sink is caller-owned scratch memory.
    // CEP:COST: O(items taken).
    // CEP:EVIDENCE: unit test test_deferred_work_ring; Kani harness proof_deferred_drain_fifo.
    // CEP:SECURITY: Drained items carry identifiers the consumer re-resolves fail-closed.
    pub fn drain_deferred(&mut self, sink: &mut [DeferredItem]) -> usize {
        self.deferred.drain(sink)
    }

    /// The fail-closed identifier resolution: bounds, occupancy, generation.
    // CEP:WHAT: Resolves one untrusted identifier to a live slot index.
    // CEP:WHY: One resolution core keeps every identifier-taking operation on one checked path (standards 23.6.1 no duplicated checks) and the classification total.
    // CEP:STATUS: complete
    // CEP:FAILURE: LineIdInvalid, LineIdEmpty, or StaleLineId; no other outcome exists for any u64 identifier. The generation check precedes the occupancy check, so a retired identifier (whose slot's generation advanced past it) classifies as StaleLineId and a generation-matching identifier on an unallocated slot classifies as LineIdEmpty.
    // CEP:ASSUMES: The identifier is untrusted; no assumption about its provenance.
    // CEP:COST: O(1); one bounds check, one occupancy check, one generation compare.
    // CEP:EVIDENCE: unit test test_line_id_fail_closed_generation; Kani harness proof_line_id_fail_closed.
    // CEP:SECURITY: Identifier forgery resistance: any u64 either resolves or fails closed.
    pub(crate) fn resolve(&self, id: LineId) -> Result<usize, IntrError> {
        let index = id.slot_index() as usize;
        if index >= self.slots.len() {
            return Err(IntrError::LineIdInvalid);
        }
        if self.slots[index].generation != id.generation() {
            return Err(IntrError::StaleLineId);
        }
        if !self.slots[index].allocated {
            return Err(IntrError::LineIdEmpty);
        }
        Ok(index)
    }

    /// Claims the requested vector or the lowest free one.
    // CEP:WHAT: Maps the configuration's vector request onto the allocator.
    // CEP:WHY: design.md 3.6 vector allocation with named claims (MSI/MSI-X sources) and default claims; one mapping keeps the exhaustion classification single-sourced.
    // CEP:STATUS: complete
    // CEP:FAILURE: Propagates VectorReserved, VectorInUse, and VectorExhausted exactly.
    // CEP:ASSUMES: The requested vector is untrusted.
    // CEP:COST: O(1) for a specific claim, O(VECTOR_WORDS) for the lowest-free scan.
    // CEP:EVIDENCE: unit test test_table_registration_paths.
    // CEP:SECURITY: Untrusted vector requests fail closed at the allocator.
    fn claim_vector(&mut self, requested: Option<u8>) -> Result<u8, IntrError> {
        match requested {
            Some(vector) => self.vectors.allocate_specific(vector).map(|()| vector),
            None => match self.vectors.allocate() {
                Some(vector) => Ok(vector),
                None => Err(IntrError::VectorExhausted),
            },
        }
    }

    /// Releases a just-claimed vector while unwinding a refused registration.
    // CEP:WHAT: Reverts one claim and surfaces the original refusal unless the release itself fails.
    // CEP:WHY: The registration transaction needs exactly one unwind path; if the release of a just-claimed vector fails, that allocator inconsistency is louder than the original refusal.
    // CEP:STATUS: complete
    // CEP:FAILURE: Propagates the release error if one occurs; otherwise the original error.
    // CEP:ASSUMES: The vector was claimed by this table in the same registration attempt.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_table_registration_paths (TableFull revert path).
    // CEP:SECURITY: No silent claim leaks on refused registrations.
    fn revert_claim(&mut self, vector: u8, failure: IntrError) -> IntrError {
        let revert = self.vectors.free(vector);
        match revert {
            Err(error) => error,
            Ok(()) => failure,
        }
    }

    /// Pops one slot off the intrusive free list.
    // CEP:WHAT: Takes the free-list head.
    // CEP:WHY: O(1) slot allocation for registration.
    // CEP:STATUS: complete
    // CEP:FAILURE: None when the list is exhausted; the caller turns that into TableFull after reverting the claim.
    // CEP:ASSUMES: The list covers exactly the unallocated slots, each once.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_table_registration_paths.
    // CEP:SECURITY: The pop is the only path to a free slot.
    fn pop_free_slot(&mut self) -> Option<u32> {
        let index = self.free_head?;
        self.free_head = self.slots[index as usize].next_free;
        Some(index)
    }

    /// Clears every slot and chains the free list in slot order.
    // CEP:WHAT: Builds the initial free chain over the backing.
    // CEP:WHY: The fused clear-and-chain pass is the deterministic fresh state for caller-supplied memory.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; the slice is validated nonempty by the caller.
    // CEP:ASSUMES: Slot count fits u32 (validated by the constructor before the call).
    // CEP:COST: O(slots).
    // CEP:EVIDENCE: unit tests across the matrix.
    // CEP:SECURITY: No stale slot content survives construction.
    fn build_free_list(slots: &mut [LineEntry]) -> Option<u32> {
        let mut head = None;
        for (index, slot) in slots.iter_mut().enumerate().rev() {
            *slot = LineEntry::empty();
            slot.next_free = head;
            head = Some(index as u32);
        }
        head
    }
}
