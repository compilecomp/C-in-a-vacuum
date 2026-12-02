// CEP:FILE: source/kernel/civ-block/src/request.rs
// CEP:WHAT: The block request domain: the Read/Write/Flush opcode, the validated BlockRequest record (logical block address, block count, buffer identifier, deadline tick), the generation-stamped opaque RequestId, and the buffer-class derivation used by the merge policy.
// CEP:WHY: design.md 6.1 requires request objects as the unit of the block layer's lifecycle; 5.3 requires every device- and caller-supplied field to be validated before use; the identifier encoding (u16 generation above a u32 slot index) is the civ-proc/civ-time ABA pattern that makes identifier reuse fail closed after completion, cancellation, or timeout.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: BlockRequest::validate returns typed BlockError values (InvalidCount, InvalidFlush, AddressOverflow, ByteOverflow) and mutates nothing; the record constructors and accessors are total.
// CEP:ASSUMES: The block size is supplied by the queue (nonzero, validated at construction); the buffer identifier is opaque to this crate with its top byte reserved as the merge buffer class; deadlines are absolute ticks in the caller's clock domain (the clock itself is the CEP-134 integration point).
// CEP:COST: O(1) for every constructor, accessor, and validation; Copy types with no drop glue.
// CEP:EVIDENCE: validation and identifier assertions in source/kernel/civ-block/tests/block_tests.rs; Kani harnesses proof_enqueue_dequeue_conservation and proof_completion_validation_fail_closed in source/kernel/civ-block/src/proofs.rs.
// CEP:SECURITY: Threat model TM-2 (malicious caller): every field is untrusted and validated before any state change. TM-1: the identifier keeps every supplied bit (no silent truncation); out-of-domain bits reject the identifier whole at the queue boundary.

//! Block request records and generation-stamped request identifiers.

use crate::error::BlockError;

/// The bit position where the request slot index ends and the u16
/// generation begins inside a request identifier.
// CEP:WHAT: The identifier layout constant separating the u32 slot index from the u16 generation.
// CEP:WHY: Request identifiers pack the request slot index in the low 32 bits and the slot's live u16 generation above it (the civ-proc pattern); naming the split keeps minting and resolution from drifting apart.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Slot counts never reach the u32 index domain limit (the queue is caller-backed and bounded far below it).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: identifier round-trip and staleness tests in tests/block_tests.rs; Kani harness proof_completion_validation_fail_closed.
pub const REQUEST_GENERATION_SHIFT: u32 = 32;

/// The bit position above which a request identifier must be zero
/// (the u48 identifier domain limit).
// CEP:WHAT: The high-bit bound of the identifier encoding.
// CEP:WHY: An identifier packs a u32 index and a u16 generation into 48 bits; the top 16 bits of a well-formed identifier are zero, so an untrusted completion identifier with dirty high bits fails closed instead of being silently truncated (TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: forged-identifier rejection tests in tests/block_tests.rs; Kani harness proof_completion_validation_fail_closed.
pub const REQUEST_ID_HIGH_SHIFT: u32 = 48;

/// The exclusive upper bound of well-formed identifier raw values.
// CEP:WHAT: The identifier domain limit as a comparable u64.
// CEP:WHY: Resolution checks raw < REQUEST_ID_DOMAIN_LIMIT in one comparison; one named constant keeps the boundary exact (a raw value of the limit itself is malformed, one below it is well-formed).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: boundary probes in tests/block_tests.rs.
pub const REQUEST_ID_DOMAIN_LIMIT: u64 = 1u64 << REQUEST_ID_HIGH_SHIFT;

/// The mask isolating the u32 slot index inside a raw identifier.
// CEP:WHAT: The index mask of the identifier encoding.
// CEP:WHY: Index extraction masks the low 32 bits; one named constant keeps extraction and validation single-sourced (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: REQUEST_ID_DOMAIN_LIMIT is a power of two consistent with this mask.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: identifier round-trip tests in tests/block_tests.rs.
pub const REQUEST_INDEX_MASK: u64 = u32::MAX as u64;

/// The mask isolating the u16 generation inside a raw identifier.
// CEP:WHAT: The generation mask of the identifier encoding.
// CEP:WHY: Generation extraction masks the 16 bits above the index; one named constant keeps the encoding closed over named values.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: REQUEST_ID_DOMAIN_LIMIT is a power of two consistent with this mask.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: identifier round-trip tests in tests/block_tests.rs.
pub const REQUEST_GENERATION_MASK: u64 = u16::MAX as u64;

/// The bit position where the opaque buffer identifier's merge class begins.
// CEP:WHAT: The buffer-class shift of the buffer identifier encoding.
// CEP:WHY: The merge policy requires two requests to share a buffer class (the same memory pool or DMA domain) before coalescing; the caller encodes the class in the top byte of the opaque u32 buffer identifier and the low 24 bits stay opaque, so the derivation is one shift with no table.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The caller encodes the class; this crate never interprets the low 24 bits (the real DMA mapping behind them is ticket CEP-133).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: merge class tests in tests/block_tests.rs; Kani harness proof_merge_adjacent_exact.
pub const BUFFER_CLASS_SHIFT: u32 = 24;

/// The block transfer opcodes of the model.
///
/// `Flush` is the ordering barrier opcode: it carries no data, so its
/// block count and buffer identifier must both be zero (enforced by
/// [`BlockRequest::validate`]).
// CEP:WHAT: The opcode enum of the block request domain.
// CEP:WHY: design.md 6.1 request objects are typed by operation; separating the flush opcode from the data opcodes is what lets validation and the merge policy treat barrier semantics structurally instead of by flag fields.
// CEP:STATUS: complete
// CEP:FAILURE: none; total enum with no failure paths.
// CEP:ASSUMES: none.
// CEP:COST: O(1) compare; fieldless enum.
// CEP:EVIDENCE: opcode-sensitive assertions across the test matrix.
// CEP:SECURITY: The opcode is untrusted caller input and gates validation.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Opcode {
    /// Read blocks from the device into the buffer.
    Read,
    /// Write blocks from the buffer to the device.
    Write,
    /// Force previously submitted writes to durable storage (no data transfer).
    Flush,
}

/// One block request as submitted by the filesystem layer.
///
/// The record is plain data: the opcode, the logical block address of
/// the transfer, the block count (nonzero for read and write, zero for
/// flush), the opaque buffer identifier, and the absolute deadline tick
/// used by the timeout scan. Validation is a separate step
/// ([`BlockRequest::validate`]) so the queue's submission path is the
/// single enforcement point; the fields are private so a request cannot
/// be constructed in a shape the constructor did not see.
// CEP:WHAT: The block request record submitted to the queue.
// CEP:WHY: design.md 6.1 request objects; a plain Copy record keeps the submission, merge, and timeout paths free of layout details while private fields keep validation single-sourced.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own (validation is a separate total function).
// CEP:ASSUMES: Field semantics are enforced by validate at the queue boundary; the deadline is in the caller's tick domain.
// CEP:COST: O(1) per constructor and accessor; Copy type with no drop glue.
// CEP:EVIDENCE: validation tests in tests/block_tests.rs.
// CEP:SECURITY: Threat model TM-2: every field is untrusted caller input; validate runs before any queue state changes.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct BlockRequest {
    pub(crate) opcode: Opcode,
    pub(crate) lba: u64,
    pub(crate) count: u16,
    pub(crate) buffer_id: u32,
    pub(crate) deadline: u64,
}

impl BlockRequest {
    /// Builds one request from caller-supplied fields.
    ///
    /// Construction performs no validation: the record is checked when
    /// it reaches a queue ([`BlockQueue::enqueue`](crate::BlockQueue::enqueue)),
    /// which is the single fail-closed enforcement point.
    // CEP:WHAT: Constructs one block request from raw caller fields.
    // CEP:WHY: The filesystem layer builds requests field by field; one total constructor keeps the private-field boundary while validation stays a queue-boundary obligation (design.md 5.3).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function (invalid shapes fail later, at validation).
    // CEP:ASSUMES: The caller intends a valid request; validation is deferred to the queue.
    // CEP:COST: O(1); constant fold.
    // CEP:EVIDENCE: construction across the test matrix and the Kani harnesses.
    #[inline]
    pub const fn new(opcode: Opcode, lba: u64, count: u16, buffer_id: u32, deadline: u64) -> Self {
        Self {
            opcode,
            lba,
            count,
            buffer_id,
            deadline,
        }
    }

    /// The empty record value for backing-store initialization.
    // CEP:WHAT: Constructs the empty request value.
    // CEP:WHY: Slot and ring backing stores need one named initializer so uninitialized caller memory can never surface as a live request (the civ-time entry pattern).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Liveness is determined by the owning slot's state, never by the record contents.
    // CEP:COST: O(1); constant fold.
    // CEP:EVIDENCE: backing validation tests in tests/block_tests.rs.
    #[inline]
    pub const fn empty() -> Self {
        Self {
            opcode: Opcode::Read,
            lba: 0,
            count: 0,
            buffer_id: 0,
            deadline: 0,
        }
    }

    /// The transfer opcode.
    // CEP:WHAT: Returns the request's opcode.
    // CEP:WHY: The merge policy and the flush barrier branch on the opcode structurally.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: opcode assertions across the test matrix.
    #[inline]
    pub const fn opcode(&self) -> Opcode {
        self.opcode
    }

    /// The logical block address of the first block.
    // CEP:WHAT: Returns the request's logical block address.
    // CEP:WHY: The merge adjacency arithmetic and the completion record consume the address.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: geometry assertions across the test matrix.
    #[inline]
    pub const fn lba(&self) -> u64 {
        self.lba
    }

    /// The block count of the transfer (zero only for flush).
    // CEP:WHAT: Returns the request's block count.
    // CEP:WHY: Validation, merge capacity, and completion accounting consume the count.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: count assertions across the test matrix.
    #[inline]
    pub const fn count(&self) -> u16 {
        self.count
    }

    /// The opaque buffer identifier (top byte is the merge class).
    // CEP:WHAT: Returns the request's buffer identifier.
    // CEP:WHY: The completion record returns it to the filesystem layer; the merge policy compares its class.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The identifier is opaque except for the class byte (the DMA mapping behind it is ticket CEP-133).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: buffer assertions across the test matrix.
    #[inline]
    pub const fn buffer_id(&self) -> u32 {
        self.buffer_id
    }

    /// The absolute deadline tick for the timeout scan.
    // CEP:WHAT: Returns the request's deadline tick.
    // CEP:WHY: The timeout scan fires exactly when deadline < now; the deadline is the request's only time-domain field (the clock source is ticket CEP-134).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The tick domain is the caller's; the queue holds no clock.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: timeout boundary tests in tests/block_tests.rs; Kani harness proof_timeout_fire_exactness.
    #[inline]
    pub const fn deadline(&self) -> u64 {
        self.deadline
    }

    /// Whether this request is a flush (ordering barrier).
    // CEP:WHAT: Reports whether the request is a flush.
    // CEP:WHY: The flush barrier and the merge policy branch on flush semantics structurally (a flush never merges and orders completions).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one enum compare.
    // CEP:EVIDENCE: flush barrier tests in tests/block_tests.rs; Kani harness proof_flush_barrier_order.
    #[inline]
    pub const fn is_flush(&self) -> bool {
        matches!(self.opcode, Opcode::Flush)
    }

    /// Validates the request geometry against a device block size.
    ///
    /// The exact contract, per opcode:
    ///
    /// - `Flush`: the block count must be zero and the buffer identifier
    ///   must be zero; anything else is [`BlockError::InvalidFlush`].
    /// - `Read`/`Write`: the block count must be at least one
    ///   ([`BlockError::InvalidCount`]).
    /// - Every opcode: `lba + count` must not overflow the u64 domain
    ///   ([`BlockError::AddressOverflow`]) and `count * block_size` must
    ///   not overflow the u64 domain ([`BlockError::ByteOverflow`]).
    ///
    /// The function is total and mutates nothing; on `Ok` the request is
    /// geometrically valid for the given block size.
    // CEP:ID: CS-d121
    // CEP:WHAT: Validates one request's geometry against the device block size with typed rejections and no mutation.
    // CEP:WHY: design.md 5.3 (device and caller input untrusted) and 6.1 request objects: the submission path must reject zero-length transfers, data-carrying flushes, and address or byte-length overflow before any queue state changes; the checked arithmetic discharges the overflow obligations exactly (TM-2).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidFlush for a flush with a nonzero count or buffer, InvalidCount for a data request with a zero count, AddressOverflow when lba + count leaves the u64 domain, and ByteOverflow when count * block_size leaves the u64 domain; every rejection is a pure return value.
    // CEP:ASSUMES: block_size is nonzero (the queue's constructor rejects a zero block size before any request is validated); the deadline is unconstrained (any tick is a legal deadline).
    // CEP:COST: O(1); two checked adds and one multiply, no state touched.
    // CEP:EVIDENCE: test_enqueue_rejects_invalid_requests in tests/block_tests.rs; the validation arms are exercised on every Kani harness's submission path.
    // CEP:SECURITY: Threat model TM-2: every field is untrusted; validation precedes the queue's first mutation (transactional rejection).
    pub const fn validate(&self, block_size: u64) -> Result<(), BlockError> {
        if let Opcode::Flush = self.opcode {
            if self.count != 0 {
                return Err(BlockError::InvalidFlush);
            }
            if self.buffer_id != 0 {
                return Err(BlockError::InvalidFlush);
            }
        } else if self.count == 0 {
            return Err(BlockError::InvalidCount);
        }
        if self.lba.checked_add(self.count as u64).is_none() {
            return Err(BlockError::AddressOverflow);
        }
        if (self.count as u64).checked_mul(block_size).is_none() {
            return Err(BlockError::ByteOverflow);
        }
        Ok(())
    }
}

/// The merge buffer class of an opaque buffer identifier.
///
/// The class is the top byte of the identifier (`buffer_id >>
/// BUFFER_CLASS_SHIFT`); the low 24 bits stay opaque to this crate. The
/// merge policy coalesces two requests only when their classes are
/// equal, because the merged transfer must land in the same buffer
/// domain. The mapping from a class to real DMA resources is the
/// declared integration point of ticket CEP-133.
// CEP:WHAT: Derives the merge buffer class from an opaque buffer identifier.
// CEP:WHY: The elevator merge policy requires same-class buffers; deriving the class with one shift over the caller's encoding keeps the rule total and free of tables while the identifier stays opaque below the class byte (design.md 6.1 request merger).
// CEP:STATUS: complete
// CEP:FAILURE: none; total over every u32 identifier.
// CEP:ASSUMES: The caller encodes the class in the top byte; the class value itself is uninterpreted.
// CEP:COST: O(1); one shift.
// CEP:EVIDENCE: class-difference merge tests in tests/block_tests.rs; Kani harness proof_merge_adjacent_exact.
// CEP:SECURITY: The class is untrusted caller input used only as an equality key; no memory authority derives from it (the DMA binding is ticket CEP-133).
#[inline]
pub const fn buffer_class(buffer_id: u32) -> u32 {
    buffer_id >> BUFFER_CLASS_SHIFT
}

/// An opaque request identifier: a u32 slot index in the low bits and
/// the slot's live u16 generation above it.
///
/// Identifiers are minted by the queue when a request is handed to the
/// device model ([`BlockQueue::pop_front`](crate::BlockQueue::pop_front))
/// and travel to the device and back inside a completion. The
/// generation field is the ABA defense: every drain of a slot advances
/// its generation, so an identifier for a retired request fails closed
/// with [`BlockError::StaleCompletion`] after the slot is reused, and a
/// completed-but-undrained request rejects its identifier with
/// [`BlockError::DuplicateCompletion`].
///
/// `from_raw` keeps every supplied bit: an identifier with nonzero bits
/// above bit 47 is malformed and fails closed at resolution with
/// [`BlockError::UnknownCompletion`] rather than being truncated (TM-1).
/// The u16 generation width leaves one documented residual: a slot
/// drained 65536 times can re-mint an identifier still equal to one
/// minted 65536 generations earlier; the alias is recorded in the crate
/// documentation, not silently assumed.
// CEP:WHAT: The opaque generation-stamped request identifier type.
// CEP:WHY: design.md 6.1 completion queues must validate untrusted identifiers (5.3 device input untrusted); the index-plus-generation encoding is the civ-proc/civ-time pattern that makes reuse fail closed.
// CEP:STATUS: complete
// CEP:FAILURE: none; the type is plain data. Resolution at the queue boundary returns the typed rejections (UnknownCompletion, StaleCompletion, DuplicateCompletion).
// CEP:ASSUMES: The encoding is index below bit 32, generation in bits 32..47, and zero above bit 47; generations wrap after 65536 drains of one slot (the recorded residual).
// CEP:COST: O(1) packing and extraction.
// CEP:EVIDENCE: identifier round-trip, forgery, and staleness tests in tests/block_tests.rs; Kani harness proof_completion_validation_fail_closed.
// CEP:SECURITY: Threat model TM-1: completions carry untrusted identifiers; from_raw preserves all bits so malformed identifiers reject whole, and the generation stamp defeats replay of retired identifiers.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct RequestId(u64);

impl RequestId {
    /// Packs a slot index and a live generation into an identifier.
    // CEP:WHAT: Packs a slot index and generation into the identifier encoding.
    // CEP:WHY: Minting is the queue's single producer of identifiers; one packing function keeps the encoding single-sourced.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total for every index and generation (the packed value is always well-formed).
    // CEP:ASSUMES: The index is within the queue's slot backing (the mint site's obligation).
    // CEP:COST: O(1); one shift, one or.
    // CEP:EVIDENCE: identifier round-trip tests in tests/block_tests.rs.
    #[inline]
    pub const fn pack(index: u32, generation: u16) -> Self {
        Self(((generation as u64) << REQUEST_GENERATION_SHIFT) | index as u64)
    }

    /// Wraps an untrusted raw identifier value (every bit preserved).
    // CEP:WHAT: Wraps a raw u64 completion identifier without normalization.
    // CEP:WHY: The device-injected identifier must be validated, not truncated: keeping all 64 bits lets resolution reject out-of-domain identifiers whole (TM-1, the anti-truncation contract).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function (malformed values fail later, at resolution).
    // CEP:ASSUMES: The value is untrusted device input.
    // CEP:COST: O(1); one move.
    // CEP:EVIDENCE: forged-identifier rejection tests in tests/block_tests.rs; Kani harness proof_completion_validation_fail_closed.
    // CEP:SECURITY: Threat model TM-1: no normalization happens here on purpose.
    #[inline]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// The raw 64-bit value (for logging and test comparisons).
    // CEP:WHAT: Returns the identifier's raw u64 value.
    // CEP:WHY: Diagnostics and tests compare identifiers as whole values; the accessor keeps the field private otherwise.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: identifier comparisons across the test matrix.
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// The slot index component (low 32 bits).
    // CEP:WHAT: Extracts the slot index from the identifier.
    // CEP:WHY: Resolution bounds-checks and addresses the slot with this component.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor (a malformed identifier still extracts an index; resolution rejects the identifier first).
    // CEP:ASSUMES: Used only after the well-formedness check on untrusted identifiers.
    // CEP:COST: O(1); one mask.
    // CEP:EVIDENCE: identifier round-trip tests in tests/block_tests.rs.
    #[inline]
    pub const fn index(self) -> u32 {
        (self.0 & REQUEST_INDEX_MASK) as u32
    }

    /// The generation component (bits 32..47).
    // CEP:WHAT: Extracts the generation from the identifier.
    // CEP:WHY: Resolution's staleness check compares this against the slot's live generation.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Used only after the well-formedness check on untrusted identifiers.
    // CEP:COST: O(1); one shift, one mask.
    // CEP:EVIDENCE: staleness tests in tests/block_tests.rs.
    #[inline]
    pub const fn generation(self) -> u16 {
        ((self.0 >> REQUEST_GENERATION_SHIFT) & REQUEST_GENERATION_MASK) as u16
    }

    /// Whether the identifier is inside the u48 encoding domain
    /// (the high 16 bits are zero).
    // CEP:WHAT: Reports whether the identifier is well-formed.
    // CEP:WHY: Resolution rejects out-of-domain identifiers (raw at or above REQUEST_ID_DOMAIN_LIMIT) with UnknownCompletion before any slot is addressed; this predicate is that exact boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one compare.
    // CEP:EVIDENCE: forged-identifier tests in tests/block_tests.rs; Kani harness proof_completion_validation_fail_closed.
    #[inline]
    pub const fn is_wellformed(self) -> bool {
        self.0 < REQUEST_ID_DOMAIN_LIMIT
    }
}
