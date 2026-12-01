// CEP:FILE: source/kernel/civ-klog/src/record.rs
// CEP:WHAT: The fixed-format kernel log record: the LogLevel and LogFacility enums with total discriminant codecs, the registered core message-id constants with per-id argument semantics, and the Copy LogRecord structure that carries one logged event as plain data.
// CEP:WHY: design.md 3.1 kernel logging requires bounded, deterministic diagnostics; a fixed-size record with enumerated level and facility and registered message ids is the record layer of that contract (no dynamic formatting on any kernel logging path, per standards Law 1 and design.md 16.3, recorded as the crate's primary design decision in src/lib.rs).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The structure itself has no failure path; discriminant validation happens at the codec boundary (src/codec.rs) and returns KlogError::InvalidLevel or KlogError::InvalidFacility.
// CEP:ASSUMES: The level and facility enumerations are closed sets; adding a variant is a registry-visible change. Message ids below MSG_RESERVED_LIMIT are the registered core set; ids at or above it are legal u16 values whose interpretation is the crash-dump reader's scope.
// CEP:COST: The record is 40 bytes of plain data (matching the codec frame); construction, copy, and comparison are O(1) with no allocation, no branches except the discriminant codecs, which are O(1) matches.
// CEP:EVIDENCE: discriminant totals pinned by test_enum_codecs_total_over_code_space and round-trip assertions in test_codec_round_trip_fail_closed (tests/klog_tests.rs); Kani harness CS-b47.
// CEP:SECURITY: Level, facility, and message id are attacker-controlled at the decode boundary only; both are validated against the closed sets before a LogRecord exists (fail closed, threat model TM-2).

//! The fixed-format kernel log record and its closed enumerations.

/// Severity of one log record, ordered from most severe to most verbose.
///
/// The discriminant bytes are part of the codec contract (src/codec.rs);
/// `from_u8` accepts exactly the four registered codes and rejects every
/// other byte, so a forged level cannot enter a decoded record.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum LogLevel {
    /// Error: the operation failed; post-mortem evidence expected.
    Error,
    /// Warn: the operation succeeded but a boundary was reached.
    Warn,
    /// Info: a state transition worth recording unconditionally.
    Info,
    /// Debug: diagnostic detail, optionally recorded (assertion holds).
    Debug,
}

/// Code of [`LogLevel::Error`] in the codec.
pub const LEVEL_ERROR_CODE: u8 = 0;
/// Code of [`LogLevel::Warn`] in the codec.
pub const LEVEL_WARN_CODE: u8 = 1;
/// Code of [`LogLevel::Info`] in the codec.
pub const LEVEL_INFO_CODE: u8 = 2;
/// Code of [`LogLevel::Debug`] in the codec.
pub const LEVEL_DEBUG_CODE: u8 = 3;

impl LogLevel {
    /// Maps a codec byte to a level; `None` for every unregistered byte.
    ///
    /// Total over the full u8 range: no input panics, every byte yields
    /// either one of the four levels or `None`.
    // CEP:WHAT: Decodes the level discriminant, accepting exactly the four registered codes.
    // CEP:WHY: The decode boundary must fail closed on untrusted bytes (threat model TM-2); a total match with a None default is the closed-set validation.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; the function is total over u8.
    // CEP:ASSUMES: The closed set is the four constants above; adding a level is a codec-visible change.
    // CEP:COST: O(1); one match, no allocation.
    // CEP:EVIDENCE: test_enum_codecs_total_over_code_space sweeps the full u8 range.
    pub fn from_u8(code: u8) -> Option<Self> {
        match code {
            LEVEL_ERROR_CODE => Some(LogLevel::Error),
            LEVEL_WARN_CODE => Some(LogLevel::Warn),
            LEVEL_INFO_CODE => Some(LogLevel::Info),
            LEVEL_DEBUG_CODE => Some(LogLevel::Debug),
            _ => None,
        }
    }

    /// Maps the level to its codec byte (the inverse of `from_u8`).
    // CEP:WHAT: Encodes the level as its registered codec byte.
    // CEP:WHY: The codec frame stores the level as one byte; the mapping is the enum discriminant, kept explicit so the wire format does not depend on implicit repr values.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over the four variants.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); no allocation.
    // CEP:EVIDENCE: round-trip assertions in test_codec_round_trip_fail_closed and harness CS-b47.
    pub fn as_u8(self) -> u8 {
        match self {
            LogLevel::Error => LEVEL_ERROR_CODE,
            LogLevel::Warn => LEVEL_WARN_CODE,
            LogLevel::Info => LEVEL_INFO_CODE,
            LogLevel::Debug => LEVEL_DEBUG_CODE,
        }
    }
}

/// Kernel subsystem that produced a record. One variant per crate-family
/// member so facility accounting is closed over the kernel's own sources.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum LogFacility {
    /// Kernel core and logging (this crate, boot, panic path).
    Kernel,
    /// Physical memory manager (civ-pmm).
    Mem,
    /// Process manager (civ-proc).
    Proc,
    /// Scheduler (civ-sched).
    Sched,
    /// Synchronization primitives (civ-sync).
    Sync,
    /// Interrupt subsystem (design.md 3.6).
    Intr,
    /// Exception handling (civ-exn).
    Exn,
    /// Time and timers (design.md 3.1 kernel resource accounting).
    Time,
    /// Kernel heap (civ-heap).
    Heap,
    /// Virtual memory manager (civ-vmm).
    Vmm,
    /// Random number generator (design.md 1.1.26).
    Rng,
}

/// Code of [`LogFacility::Kernel`] in the codec.
pub const FACILITY_KERNEL_CODE: u8 = 0;
/// Code of [`LogFacility::Mem`] in the codec.
pub const FACILITY_MEM_CODE: u8 = 1;
/// Code of [`LogFacility::Proc`] in the codec.
pub const FACILITY_PROC_CODE: u8 = 2;
/// Code of [`LogFacility::Sched`] in the codec.
pub const FACILITY_SCHED_CODE: u8 = 3;
/// Code of [`LogFacility::Sync`] in the codec.
pub const FACILITY_SYNC_CODE: u8 = 4;
/// Code of [`LogFacility::Intr`] in the codec.
pub const FACILITY_INTR_CODE: u8 = 5;
/// Code of [`LogFacility::Exn`] in the codec.
pub const FACILITY_EXN_CODE: u8 = 6;
/// Code of [`LogFacility::Time`] in the codec.
pub const FACILITY_TIME_CODE: u8 = 7;
/// Code of [`LogFacility::Heap`] in the codec.
pub const FACILITY_HEAP_CODE: u8 = 8;
/// Code of [`LogFacility::Vmm`] in the codec.
pub const FACILITY_VMM_CODE: u8 = 9;
/// Code of [`LogFacility::Rng`] in the codec.
pub const FACILITY_RNG_CODE: u8 = 10;

impl LogFacility {
    /// Maps a codec byte to a facility; `None` for every unregistered byte.
    ///
    /// Total over the full u8 range, mirroring [`LogLevel::from_u8`].
    // CEP:WHAT: Decodes the facility discriminant, accepting exactly the eleven registered codes.
    // CEP:WHY: The decode boundary must fail closed on untrusted bytes (threat model TM-2); a total match with a None default is the closed-set validation.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; the function is total over u8.
    // CEP:ASSUMES: The closed set is the eleven constants above; adding a facility is a codec-visible change and a crate-family event.
    // CEP:COST: O(1); one match, no allocation.
    // CEP:EVIDENCE: test_enum_codecs_total_over_code_space sweeps the full u8 range.
    pub fn from_u8(code: u8) -> Option<Self> {
        match code {
            FACILITY_KERNEL_CODE => Some(LogFacility::Kernel),
            FACILITY_MEM_CODE => Some(LogFacility::Mem),
            FACILITY_PROC_CODE => Some(LogFacility::Proc),
            FACILITY_SCHED_CODE => Some(LogFacility::Sched),
            FACILITY_SYNC_CODE => Some(LogFacility::Sync),
            FACILITY_INTR_CODE => Some(LogFacility::Intr),
            FACILITY_EXN_CODE => Some(LogFacility::Exn),
            FACILITY_TIME_CODE => Some(LogFacility::Time),
            FACILITY_HEAP_CODE => Some(LogFacility::Heap),
            FACILITY_VMM_CODE => Some(LogFacility::Vmm),
            FACILITY_RNG_CODE => Some(LogFacility::Rng),
            _ => None,
        }
    }

    /// Maps the facility to its codec byte (the inverse of `from_u8`).
    // CEP:WHAT: Encodes the facility as its registered codec byte.
    // CEP:WHY: The codec frame stores the facility as one byte; the mapping is the enum discriminant, kept explicit so the wire format does not depend on implicit repr values.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over the eleven variants.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); no allocation.
    // CEP:EVIDENCE: round-trip assertions in test_codec_round_trip_fail_closed and harness CS-b47.
    pub fn as_u8(self) -> u8 {
        match self {
            LogFacility::Kernel => FACILITY_KERNEL_CODE,
            LogFacility::Mem => FACILITY_MEM_CODE,
            LogFacility::Proc => FACILITY_PROC_CODE,
            LogFacility::Sched => FACILITY_SCHED_CODE,
            LogFacility::Sync => FACILITY_SYNC_CODE,
            LogFacility::Intr => FACILITY_INTR_CODE,
            LogFacility::Exn => FACILITY_EXN_CODE,
            LogFacility::Time => FACILITY_TIME_CODE,
            LogFacility::Heap => FACILITY_HEAP_CODE,
            LogFacility::Vmm => FACILITY_VMM_CODE,
            LogFacility::Rng => FACILITY_RNG_CODE,
        }
    }
}

/// Message id 0 is reserved: no core message uses it, and the empty
/// record (never observable through the ring) carries it.
pub const MSG_RESERVED_ZERO: u16 = 0;

/// Kernel, level Info: boot entered a stage. arg0 is the boot stage
/// number, arg1 is the stage's entry tick token.
pub const MSG_BOOT_START: u16 = 1;

/// Kernel, level Info: boot completed. arg0 is the total tick token at
/// completion, arg1 is unused (0).
pub const MSG_BOOT_COMPLETE: u16 = 2;

/// Kernel, level Warn: the ring evicted its oldest record. arg0 is the
/// saturating eviction total, arg1 is the evicted record's sequence.
pub const MSG_RING_EVICT: u16 = 3;

/// Kernel, level Warn: a message was dropped by rate limiting. arg0 is
/// the saturating drop total, arg1 is the window tick.
pub const MSG_RATE_LIMIT_DROP: u16 = 4;

/// Kernel, level Error: an assertion failed. arg0 is the assertion
/// message id, arg1 is the assertion argument (arg semantics of that id).
pub const MSG_ASSERTION_FAILED: u16 = 5;

/// Mem, level Error: physical memory exhausted. arg0 is the requested
/// frame count, arg1 is the caller's token (for example a capability
/// reference or an allocation site id).
pub const MSG_MEMORY_EXHAUSTED: u16 = 6;

/// Proc, level Info: a process exited. arg0 is the process id, arg1 is
/// the exit status.
pub const MSG_PROC_EXIT: u16 = 7;

/// Sched, level Warn: a thread's wait reached the starvation bound.
/// arg0 is the thread id, arg1 is the bound in ticks.
pub const MSG_SCHED_STARVATION: u16 = 8;

/// Sync, level Error: a synchronization primitive refused an operation at
/// a sequence ceiling. arg0 is the primitive code (its facility-relative
/// constant), arg1 is the ceiling value.
pub const MSG_SYNC_SEQUENCE_OVERFLOW: u16 = 9;

/// Intr, level Warn: interrupt storm detected. arg0 is the interrupt
/// vector, arg1 is the event count in the detection window.
pub const MSG_INTERRUPT_STORM: u16 = 10;

/// Exn, level Error: an exception was not handled. arg0 is the exception
/// vector, arg1 is the machine error code.
pub const MSG_EXCEPTION_UNHANDLED: u16 = 11;

/// Time, level Warn: observed tick drift. arg0 is the expected tick,
/// arg1 is the observed tick.
pub const MSG_TICK_DRIFT: u16 = 12;

/// Heap, level Warn: a slab class is exhausted. arg0 is the class object
/// size, arg1 is the live slot count.
pub const MSG_HEAP_SLAB_EXHAUSTED: u16 = 13;

/// Vmm, level Error: a mapping request conflicted with an existing
/// mapping. arg0 is the requested region start, arg1 is the region
/// length in bytes.
pub const MSG_VMM_MAP_CONFLICT: u16 = 14;

/// Rng, level Warn: the entropy pool is below the request. arg0 is the
/// pool estimate in bits, arg1 is the request size in bits.
pub const MSG_RNG_ENTROPY_LOW: u16 = 15;

/// Exn, level Error: a panic was recorded by the crash recorder. arg0 is
/// the panic reason discriminant (PanicReason::as_u8), arg1 is the panic
/// detail token.
pub const MSG_PANIC_RECORDED: u16 = 16;

/// Exclusive upper bound of the registered core message ids: every id in
/// `1..MSG_CORE_LIMIT` is a named constant above; ids at or above it are
/// legal u16 values whose interpretation is the crash-dump reader's
/// scope (integration point, ticket CEP-119).
pub const MSG_CORE_LIMIT: u16 = 17;

/// The fixed-format kernel log record (design.md 3.1 kernel logging).
///
/// One record is one event: an enumerated severity, an enumerated
/// facility, the ring-assigned sequence, the caller-supplied timestamp
/// token, the registered message id, and the two fixed u64 arguments
/// whose semantics are defined per message id (the constants in this
/// module). There is no text field, no formatting, and no allocation:
/// the record is exactly the 40-byte codec frame of src/codec.rs and
/// nothing else. The argument convention: `arg1` is 0 when the message
/// id defines no second argument.
// CEP:ID: CS-a122
// CEP:WHAT: The LogRecord structure: 40 bytes of plain data carrying one kernel log event (level, facility, sequence, timestamp token, message id, arg0, arg1).
// CEP:WHY: design.md 3.1 kernel logging requires bounded, deterministic diagnostics; the fixed-format record is the design decision that keeps every kernel logging path free of dynamic formatting (standards Law 1; design.md 16.3), and the enumerated fields make every byte of the record accountable at the codec boundary.
// CEP:STATUS: complete
// CEP:FAILURE: none; the structure is plain data. Validation of untrusted bytes happens at the codec boundary, not here.
// CEP:ASSUMES: sequence is assigned by KernelLog (monotonic); timestamp_token semantics are the caller's (a tick token, not wall time); message ids below MSG_CORE_LIMIT follow the named-constant registry; arg semantics are per message id as documented on each constant.
// CEP:COST: O(1) copy, compare, and field access; the structure is 40 bytes; no allocation, no branches.
// CEP:EVIDENCE: round-trip and fail-closed assertions in test_codec_round_trip_fail_closed; harness CS-b47; ring FIFO assertions over sequences in test_ring_eviction_fifo_and_drop_counter.
// CEP:SECURITY: All fields except level and facility are opaque data; level and facility are closed sets, so a decoded record cannot claim a forged source or severity.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct LogRecord {
    /// Severity of the event (closed set, codec byte 34).
    pub level: LogLevel,
    /// Producing subsystem (closed set, codec byte 35).
    pub facility: LogFacility,
    /// Ring-assigned sequence; strictly monotonic per successful log.
    pub sequence: u64,
    /// Caller-supplied timestamp token (tick domain is the caller's).
    pub timestamp_token: u64,
    /// Registered message id naming the event; 0 is reserved.
    pub message_id: u16,
    /// First fixed argument; semantics per message id.
    pub arg0: u64,
    /// Second fixed argument; 0 when the message id defines none.
    pub arg1: u64,
}

impl LogRecord {
    /// The empty record: level Error, facility Kernel, every number 0.
    ///
    /// Used to clear caller-provided ring backing at construction; never
    /// observable through the ring API (only records written by `log`
    /// are readable, pinned by the FIFO drain proofs).
    // CEP:WHAT: The constant empty record used to clear backing stores deterministically.
    // CEP:WHY: KernelLog::new clears caller-supplied memory so no stale record can be observed and the constructed state is deterministic; a named constant keeps the sentinel explicit instead of an ad-hoc literal.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; a constant.
    // CEP:ASSUMES: Message id 0 (MSG_RESERVED_ZERO) marks the sentinel; no core message uses it.
    // CEP:COST: O(1); 40 bytes of stores per clearing pass.
    // CEP:EVIDENCE: construction assertions in test_ring_fail_closed_transactional; harness CS-b48.
    pub const EMPTY: LogRecord = LogRecord {
        level: LogLevel::Error,
        facility: LogFacility::Kernel,
        sequence: 0,
        timestamp_token: 0,
        message_id: MSG_RESERVED_ZERO,
        arg0: 0,
        arg1: 0,
    };
}
