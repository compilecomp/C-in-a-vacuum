// CEP:FILE: source/kernel/civ-block/src/completion.rs
// CEP:WHAT: The completion domain: the I/O status enum with its device-word codec (kernel-minted statuses are unreachable from the device), and the Completion record delivered on the completion ring for the filesystem layer to drain.
// CEP:WHY: design.md 6.1 completion queues deliver data records, not callbacks; 5.3 requires device input (the status word inside a completion entry) to be treated as untrusted, so the codec rejects every word the kernel did not define as device-reportable, including the kernel-only Timeout and Cancelled statuses (threat model TM-1).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: IoStatus::from_device_word returns BlockError::InvalidStatus for every word outside the device-reportable set and mutates nothing; the record constructors and accessors are total.
// CEP:ASSUMES: The device status word is the raw word from the completion entry; Timeout and Cancelled statuses are minted only by the queue's timeout and cancel paths; the record's fields are the queue's internal bookkeeping returned to the caller.
// CEP:COST: O(1) for the codec, constructors, and accessors; Copy types with no drop glue.
// CEP:EVIDENCE: status-codec and record assertions in source/kernel/civ-block/tests/block_tests.rs; Kani harnesses proof_completion_validation_fail_closed and proof_timeout_fire_exactness in source/kernel/civ-block/src/proofs.rs.
// CEP:SECURITY: Threat model TM-1: the status word is untrusted device input; the codec is total and fail-closed, and a device can never forge the kernel-minted failure statuses.

//! I/O statuses and the completion record.

use crate::error::BlockError;
use crate::request::{BlockRequest, Opcode, RequestId};

/// The device-reportable status word for a successful transfer.
// CEP:WHAT: The device status word meaning success.
// CEP:WHY: The codec's decodable words are named constants so the device contract is closed over named values (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The device echoes this word for successful completions.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: status codec tests in tests/block_tests.rs.
pub const DEVICE_STATUS_SUCCESS: u16 = 0;

/// The device-reportable status word for a device-side error.
// CEP:WHAT: The device status word meaning device error.
// CEP:WHY: A device error is a legal device report; the caller's error recovery consumes it (design.md 6.1).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The device echoes this word for failed transfers.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: status codec tests in tests/block_tests.rs.
pub const DEVICE_STATUS_ERROR: u16 = 1;

/// The kernel-minted status word for a timeout failure (never device-reportable).
// CEP:WHAT: The internal status word meaning timeout.
// CEP:WHY: The timeout scan mints this status; naming the word keeps the codec's rejection of device-claimed timeouts exact (a device word equal to this value fails closed with InvalidStatus).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Only the queue's timeout paths mint this status.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: timeout tests and the TM-1 codec rejection test in tests/block_tests.rs.
// CEP:SECURITY: Threat model TM-1: a device cannot report this word.
pub const DEVICE_STATUS_TIMEOUT: u16 = 2;

/// The kernel-minted status word for a cancellation (never device-reportable).
// CEP:WHAT: The internal status word meaning cancelled.
// CEP:WHY: The cancel path mints this status; naming the word keeps the codec's rejection of device-claimed cancellations exact.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Only the queue's cancel path mints this status.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cancel tests and the TM-1 codec rejection test in tests/block_tests.rs.
// CEP:SECURITY: Threat model TM-1: a device cannot report this word.
pub const DEVICE_STATUS_CANCELLED: u16 = 3;

/// The terminal status of one block request.
///
/// `Success` and `DeviceError` are device-reportable (decodable from a
/// completion entry's status word). `Timeout` and `Cancelled` are
/// kernel-minted only: the device-word codec rejects them, so a
/// malicious device cannot forge a kernel failure status (TM-1).
// CEP:WHAT: The I/O status enum of completed requests.
// CEP:WHY: design.md 6.1 error recovery needs typed outcomes; separating device-reportable from kernel-minted statuses makes the TM-1 codec boundary structural.
// CEP:STATUS: complete
// CEP:FAILURE: none; total enum with no failure paths.
// CEP:ASSUMES: The status set is closed; a new outcome requires a variant plus a codec update.
// CEP:COST: O(1) compare.
// CEP:EVIDENCE: status assertions across the test matrix.
// CEP:SECURITY: The device-reportable subset is the codec's exact domain.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum IoStatus {
    /// The device transferred the request successfully.
    Success,
    /// The device reported an error for the request.
    DeviceError,
    /// The request's deadline passed before the device completed it (kernel-minted).
    Timeout,
    /// The request was withdrawn by the kernel before completion (kernel-minted).
    Cancelled,
}

impl IoStatus {
    /// Decodes an untrusted device status word.
    ///
    /// Exactly `DEVICE_STATUS_SUCCESS` decodes to [`IoStatus::Success`]
    /// and `DEVICE_STATUS_ERROR` to [`IoStatus::DeviceError`]; every
    /// other u16 value, including the kernel-minted `Timeout` and
    /// `Cancelled` words, fails closed with
    /// [`BlockError::InvalidStatus`] (TM-1: the device cannot report
    /// kernel-internal failure statuses, and undefined words never
    /// decode).
    // CEP:WHAT: Decodes one untrusted device status word with a fail-closed codec.
    // CEP:WHY: design.md 5.3 (device input untrusted) and 6.1 error recovery: the completion path must classify the device's status word exactly or refuse it; the closed two-word domain keeps the kernel-minted statuses unforgeable (TM-1).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns BlockError::InvalidStatus for every word outside the device-reportable set; no state is touched.
    // CEP:ASSUMES: The word is the raw value from a completion entry (untrusted).
    // CEP:COST: O(1); two compares.
    // CEP:EVIDENCE: test_device_status_words_and_cancel_lifecycle in tests/block_tests.rs; Kani harness proof_completion_validation_fail_closed (symbolic word over the full u16 space).
    // CEP:SECURITY: Threat model TM-1: total fail-closed codec; no silent default and no truncation.
    #[inline]
    pub const fn from_device_word(word: u16) -> Result<Self, BlockError> {
        if word == DEVICE_STATUS_SUCCESS {
            return Ok(IoStatus::Success);
        }
        if word == DEVICE_STATUS_ERROR {
            return Ok(IoStatus::DeviceError);
        }
        Err(BlockError::InvalidStatus)
    }

    /// The canonical status word of this status value.
    // CEP:WHAT: Encodes one status into its canonical word.
    // CEP:WHY: Completion records and tests compare statuses as words; one encoder keeps the word mapping single-sourced with the codec.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over the closed status set.
    // CEP:ASSUMES: The mapping is the codec's exact inverse on the device-reportable subset.
    // CEP:COST: O(1); one match.
    // CEP:EVIDENCE: status assertions across the test matrix.
    #[inline]
    pub const fn as_word(self) -> u16 {
        match self {
            IoStatus::Success => DEVICE_STATUS_SUCCESS,
            IoStatus::DeviceError => DEVICE_STATUS_ERROR,
            IoStatus::Timeout => DEVICE_STATUS_TIMEOUT,
            IoStatus::Cancelled => DEVICE_STATUS_CANCELLED,
        }
    }

    /// Whether this status is minted by the kernel (never device-reportable).
    // CEP:WHAT: Reports whether the status is kernel-minted.
    // CEP:WHY: Diagnostics and tests state the TM-1 boundary in one predicate.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one match.
    // CEP:EVIDENCE: codec rejection tests in tests/block_tests.rs.
    #[inline]
    pub const fn is_kernel_minted(self) -> bool {
        matches!(self, IoStatus::Timeout | IoStatus::Cancelled)
    }
}

/// One completed request as delivered on the completion ring.
///
/// The record carries the request's identifier and geometry (the
/// filesystem layer correlates completions by identifier or by buffer
/// identifier), the terminal status, and the submission sequence the
/// queue stamped at enqueue time (the ordering witness used by the
/// flush barrier). Records are produced only by the queue's completion,
/// timeout, and cancel paths.
// CEP:WHAT: The completion record delivered by the completion ring.
// CEP:WHY: design.md 6.1 completion queues; a plain Copy record keeps the drain surface data-only (no callbacks) while private fields prevent forging a completion outside the crate.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: Records are meaningful only as filled by the queue.
// CEP:COST: O(1) per accessor; Copy type with no drop glue.
// CEP:EVIDENCE: record assertions across the test matrix.
// CEP:SECURITY: Delivers only data the caller itself supplied at submission time plus the queue's own bookkeeping (CIV-REQ-009).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Completion {
    request_id: RequestId,
    opcode: Opcode,
    lba: u64,
    count: u16,
    buffer_id: u32,
    status: IoStatus,
    sequence: u64,
}

impl Completion {
    /// The empty record value for backing-store initialization.
    // CEP:WHAT: Constructs the empty completion record.
    // CEP:WHY: The completion ring's caller backing needs one named initializer so uninitialized memory can never surface as a record.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Records are meaningful only as filled by the queue.
    // CEP:COST: O(1); constant fold.
    // CEP:EVIDENCE: backing validation tests in tests/block_tests.rs.
    #[inline]
    pub const fn empty() -> Self {
        Self {
            request_id: RequestId::from_raw(0),
            opcode: Opcode::Read,
            lba: 0,
            count: 0,
            buffer_id: 0,
            status: IoStatus::Success,
            sequence: 0,
        }
    }

    /// Builds one filled record (crate-internal: the queue's retire path
    /// is the only producer of completion records).
    // CEP:WHAT: Constructs one filled completion record from a retired request's data.
    // CEP:WHY: The retire path is the single producer; a crate-visible constructor keeps the private-field boundary while avoiding struct-literal duplication at the retire site.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The fields are exactly the retired request's data plus the terminal status.
    // CEP:COST: O(1); constant fold.
    // CEP:EVIDENCE: record assertions across the test matrix.
    #[inline]
    pub(crate) const fn filled(
        request_id: RequestId,
        request: BlockRequest,
        status: IoStatus,
        sequence: u64,
    ) -> Self {
        Self {
            request_id,
            opcode: request.opcode(),
            lba: request.lba(),
            count: request.count(),
            buffer_id: request.buffer_id(),
            status,
            sequence,
        }
    }

    /// The identifier of the completed request.
    // CEP:WHAT: Returns the completed request's identifier.
    // CEP:WHY: The filesystem layer correlates the completion with its own bookkeeping by the identifier it observed at pop time.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: identifier assertions across the test matrix.
    #[inline]
    pub const fn request_id(&self) -> RequestId {
        self.request_id
    }

    /// The opcode of the completed request.
    // CEP:WHAT: Returns the completed request's opcode.
    // CEP:WHY: The drain side distinguishes flush completions (ordering events) from data completions.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: opcode assertions across the test matrix.
    #[inline]
    pub const fn opcode(&self) -> Opcode {
        self.opcode
    }

    /// The logical block address of the completed request.
    // CEP:WHAT: Returns the completed request's logical block address.
    // CEP:WHY: Completion accounting and upper-layer cache invalidation consume the address.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: geometry assertions across the test matrix.
    #[inline]
    pub const fn lba(&self) -> u64 {
        self.lba
    }

    /// The block count of the completed request.
    // CEP:WHAT: Returns the completed request's block count.
    // CEP:WHY: Completion accounting consumes the count.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: count assertions across the test matrix.
    #[inline]
    pub const fn count(&self) -> u16 {
        self.count
    }

    /// The buffer identifier of the completed request.
    // CEP:WHAT: Returns the completed request's buffer identifier.
    // CEP:WHY: The drain side releases the buffer mapping keyed by the identifier it supplied at submission.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The identifier is opaque below the class byte.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: buffer assertions across the test matrix.
    #[inline]
    pub const fn buffer_id(&self) -> u32 {
        self.buffer_id
    }

    /// The terminal status of the completed request.
    // CEP:WHAT: Returns the completed request's terminal status.
    // CEP:WHY: Error recovery and retry policy branch on the typed outcome (design.md 6.1).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: status assertions across the test matrix.
    #[inline]
    pub const fn status(&self) -> IoStatus {
        self.status
    }

    /// The submission sequence the queue stamped at enqueue time.
    // CEP:WHAT: Returns the completed request's submission sequence.
    // CEP:WHY: The sequence is the ordering witness for the flush barrier; the drain side can also use it for latency accounting (design.md 16.1 scope).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The sequence is internal bookkeeping, meaningful only within one queue instance.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: sequence assertions across the test matrix.
    #[inline]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }
}
