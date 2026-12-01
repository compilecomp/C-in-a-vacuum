// CEP:FILE: source/kernel/civ-thread/src/id.rs
// CEP:WHAT: The thread identifier encoding: a u64 packing a slot index in the low SLOT_INDEX_BITS bits and a generation in the high GENERATION_BITS bits (design.md 3.3 thread identifier allocator).
// CEP:WHY: design.md 3.3 requires a thread identifier allocator; a register-sized opaque token with a generation stamp makes thread identifier reuse fail closed exactly like the process manager's identifiers (threat model TM-3 identifier-forgery class), and the 16/48 split gives every slot 2^48 reuses before the generation wraps.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own. The encoding accepts any packed value by design; resolution validates every component and fails closed.
// CEP:ASSUMES: Slot indices fit u16 (65536 slots maximum, the encoding ceiling enforced at table construction) and generations fit the 48-bit mask; after 2^48 reaps of one slot the generation wraps and a pre-wrap identifier with generation zero can alias the slot (residual of the u64 encoding, declared in the crate docs, same threat class as the process manager's 2^32 wrap recorded in TM-3).
// CEP:COST: O(1) pack/unpack; Copy type with no drop glue.
// CEP:EVIDENCE: unit test test_tid_roundtrip_encoding in source/kernel/civ-thread/tests/thread_lifecycle_tests.rs; Kani harness proof_identifier_resolution_fails_closed.
// CEP:SECURITY: Identifiers are untrusted u64 values at every boundary; the token names a thread only after resolution validates slot index, occupancy, and generation (design.md CIV-REQ-009, threat model TM-3).

//! Thread identifier encoding.

/// Bits of a packed identifier holding the slot index.
// CEP:WHAT: The slot-index field width in bits.
// CEP:WHY: The encoding must be defined in exactly one place (standards 23.6.1 no duplicated checks); a named width replaces a scattered shift literal (Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Tied to the u16 slot-index type of ThreadId::slot_index.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: unit test test_tid_roundtrip_encoding in tests/thread_lifecycle_tests.rs.
pub const SLOT_INDEX_BITS: u32 = 16;

/// Bits of a packed identifier holding the generation.
// CEP:WHAT: The generation field width in bits.
// CEP:WHY: The 16/48 split is the identifier-encoding contract; a named width keeps the split and its wrap bound (2^48 reaps) explicit in one place.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: SLOT_INDEX_BITS + GENERATION_BITS equals the u64 width; enforced by the packing arithmetic in this file.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: unit test test_tid_roundtrip_encoding in tests/thread_lifecycle_tests.rs.
pub const GENERATION_BITS: u32 = 48;

/// Mask selecting the generation bits within a packed identifier.
// CEP:WHAT: The generation field mask.
// CEP:WHY: Packing and unpacking share one mask so the field cannot drift between the two directions of the encoding.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Derived from GENERATION_BITS.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: unit test test_tid_roundtrip_encoding in tests/thread_lifecycle_tests.rs.
pub const GENERATION_MASK: u64 = (1 << GENERATION_BITS) - 1;

/// The largest encodable slot index.
// CEP:WHAT: The slot-index ceiling of the encoding.
// CEP:WHY: Table construction rejects backing stores over this index so slot indices never truncate silently (standards 66.2 truncation is a defect).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Derived from SLOT_INDEX_BITS.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: unit test test_table_rejects_invalid_backing in tests/thread_lifecycle_tests.rs.
pub const MAX_SLOT_INDEX: u16 = u16::MAX;

/// The largest table capacity the encoding supports (slot indices zero through MAX_SLOT_INDEX).
// CEP:WHAT: The table capacity ceiling of the identifier encoding.
// CEP:WHY: Construction validates the backing-store length against one named ceiling instead of a recomputed shift expression (Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Derived from SLOT_INDEX_BITS.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: unit test test_table_rejects_invalid_backing in tests/thread_lifecycle_tests.rs.
pub const MAX_TABLE_CAPACITY: usize = MAX_SLOT_INDEX as usize + 1;

/// An opaque thread identifier: slot index in the low bits, generation in
/// the high bits.
// CEP:WHAT: The opaque thread identifier packing a slot index and generation into one u64.
// CEP:WHY: A register-sized opaque token with a generation stamp makes thread identifier reuse fail closed exactly like the process manager's identifiers (threat model TM-3); resolution validates every component.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: The encoding is validated only at resolution time; the type accepts any packed value by design.
// CEP:COST: O(1) pack/unpack; Copy type with no drop glue.
// CEP:EVIDENCE: unit test test_tid_roundtrip_encoding in tests/thread_lifecycle_tests.rs; Kani harness proof_identifier_resolution_fails_closed.
// CEP:SECURITY: The token names a thread; it leaks no table internals beyond what a successful resolution returns.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ThreadId(u64);

impl ThreadId {
    /// Packs a slot index and generation into a thread identifier; the
    /// generation is masked to GENERATION_BITS.
    // CEP:WHAT: Packs a slot index and generation into the opaque identifier encoding.
    // CEP:WHY: One u64 identifier keeps the token register-sized; packing is the only place the encoding is defined.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: any index/generation pair is encodable; resolution validates.
    // CEP:COST: O(1); one mask, one shift, one OR.
    // CEP:EVIDENCE: unit test test_tid_roundtrip_encoding in tests/thread_lifecycle_tests.rs.
    #[inline]
    pub const fn pack(slot_index: u16, generation: u64) -> Self {
        let index = slot_index as u64;
        let generation = generation & GENERATION_MASK;
        Self((generation << SLOT_INDEX_BITS) | index)
    }

    /// Rebuilds an identifier from a raw value; every u64 is a legal encoding.
    // CEP:WHAT: Rebuilds a thread identifier from a raw u64 value.
    // CEP:WHY: Kernel boundaries (syscalls, IPC) deliver identifiers as raw values; one explicit unpacking constructor keeps the encoding defined in one place while resolution validates every component.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function by design.
    // CEP:ASSUMES: The raw value is untrusted; resolution validates.
    // CEP:COST: O(1); single register move.
    // CEP:EVIDENCE: unit test test_tid_roundtrip_encoding, test_forged_tids_fail_closed in tests/thread_lifecycle_tests.rs and tests/thread_resource_tests.rs.
    #[inline]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// The raw identifier value.
    // CEP:WHAT: Returns the raw u64 identifier value.
    // CEP:WHY: Identifiers cross kernel boundaries as raw values; explicit conversion marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_tid_roundtrip_encoding in tests/thread_lifecycle_tests.rs.
    #[inline]
    pub const fn as_raw(self) -> u64 {
        self.0
    }

    /// Slot index component of the identifier.
    // CEP:WHAT: Extracts the slot index from the identifier encoding.
    // CEP:WHY: Resolution's bounds check needs the index; extraction here keeps the encoding defined in one place.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one truncating cast that discards only generation bits.
    // CEP:EVIDENCE: unit test test_tid_roundtrip_encoding in tests/thread_lifecycle_tests.rs.
    #[inline]
    pub const fn slot_index(self) -> u16 {
        self.0 as u16
    }

    /// Generation component of the identifier.
    // CEP:WHAT: Extracts the generation from the identifier encoding.
    // CEP:WHY: Resolution's staleness check compares this against the slot's live generation.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one shift and one mask.
    // CEP:EVIDENCE: unit test test_tid_roundtrip_encoding in tests/thread_lifecycle_tests.rs.
    #[inline]
    pub const fn generation(self) -> u64 {
        (self.0 >> SLOT_INDEX_BITS) & GENERATION_MASK
    }
}
