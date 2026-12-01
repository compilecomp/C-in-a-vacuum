// CEP:FILE: source/kernel/civ-exn/src/page_fault.rs
// CEP:WHAT: The page-fault error-code codec: the modeled bit constants (P, W/R, U/S, RSVD, I/D), the decode of any u32 hardware code into a typed PageFaultInfo, the exact inverse encode, and the discarded-bits report for the model-unknown bits at and above bit 4.
// CEP:WHY: design.md 3.7 makes the page-fault handler the first named component of the exception subsystem, and its first input after the vector is the hardware page-fault error code; one total, panic-free codec with an exact inverse makes every bit of that code a typed field the delivery policy and the page-fault dispatcher (design.md 4.2) can consume without re-deriving bit positions, and makes the modeled-bit boundary explicit where the architecture defines more bits than this model decodes (ticket CEP-115).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: decode and encode are total over every u32; no panic path exists. The codec discards bits at and above MODELED_BIT_COUNT and reports them through unknown_bits.
// CEP:ASSUMES: The modeled bits 0..4 follow Intel 64 and IA-32 Architectures Software Developer's Manual, Volume 3, Chapter 6, "Interrupts and Exceptions" (page-fault error code: bit 0 P, bit 1 W/R, bit 2 U/S, bit 3 RSVD, bit 4 I/D); bits 5 and above (including the protection-key and enclave violation bits) are model-unknown, masked on decode, and never acted on (ticket CEP-115); the error code arrives by value from the hardware frame and is untrusted.
// CEP:COST: O(1) per decode and encode: five bit tests or five masked OR operations; no loops, no allocation.
// CEP:EVIDENCE: test_page_fault_decode_bits_and_round_trip in source/kernel/civ-exn/tests/exn_tests.rs; Kani harness CS-b38 (decode/encode round trip over the modeled bits).
// CEP:SECURITY: The error code is untrusted CPU state; decode masks to the modeled bits before any interpretation, and the discarded bits are queryable through unknown_bits so no consumer silently loses the information that decoding dropped bits (design.md CIV-REQ-009).

//! Page-fault error-code codec for the modeled five bits.

/// Number of error-code bits this model decodes.
///
/// Bits 0..4 (P, W/R, U/S, RSVD, I/D) are modeled; bits 5..31 are
/// model-unknown and masked on decode.
pub const MODELED_BIT_COUNT: u32 = 5;

/// Bit 0 (P) value: protection violation (1) versus page not present (0).
pub const BIT_P: u32 = 1;
/// Bit 1 (W/R) value: faulting access was a write (1) versus a read (0).
pub const BIT_W: u32 = 2;
/// Bit 2 (U/S) value: fault originated in user mode (1) versus supervisor mode (0).
pub const BIT_U: u32 = 4;
/// Bit 3 (RSVD) value: a reserved bit was set in a paging-structure entry.
pub const BIT_RSVD: u32 = 8;
/// Bit 4 (I/D) value: faulting access was an instruction fetch.
pub const BIT_ID: u32 = 16;

/// Mask of the modeled bits (bits 0..4) of the page-fault error code.
pub const MODELED_MASK: u32 = (1 << MODELED_BIT_COUNT) - 1;

/// The decoded form of a page-fault error code over the modeled five bits.
///
/// Every field is a boolean view of one modeled bit; the architectural bit
/// positions and meanings follow Intel 64 and IA-32 Architectures Software
/// Developer's Manual, Volume 3, Chapter 6, "Interrupts and Exceptions".
// CEP:WHAT: The decoded page-fault error code over the modeled five bits.
// CEP:WHY: Bit positions are a silent-failure hazard (a wrong shift decodes a write as a read); one typed record with named boolean fields makes the decoded meaning single-sourced and testable.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: The five fields carry exactly the modeled bits 0..4; bits at or above MODELED_BIT_COUNT are absent by construction and are only observable through PageFaultCodec::unknown_bits.
// CEP:COST: Copy type of five booleans; no drop glue.
// CEP:EVIDENCE: test_page_fault_decode_bits_and_round_trip in tests/exn_tests.rs; Kani harness CS-b38.
// CEP:SECURITY: Field values are derived from masked bits only, so untrusted high bits cannot leak into a decoded field.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct PageFaultInfo {
    /// Bit 0 (P): true for a protection violation, false for a page not present.
    protection: bool,
    /// Bit 1 (W/R): true for a write access, false for a read access.
    write: bool,
    /// Bit 2 (U/S): true for user mode, false for supervisor mode.
    user: bool,
    /// Bit 3 (RSVD): true when a reserved bit was set in a paging-structure entry.
    reserved: bool,
    /// Bit 4 (I/D): true when the faulting access was an instruction fetch.
    instruction: bool,
}

impl PageFaultInfo {
    /// Constructs a decoded record from the five modeled bit values.
    // CEP:WHAT: Builds a PageFaultInfo from explicit bit values.
    // CEP:WHY: The delivery-policy tests and the page-fault dispatcher's synthetic frames need a constructor that does not route through a raw error code.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total constructor.
    // CEP:ASSUMES: The caller passes bit semantics, not raw positions.
    // CEP:COST: O(1); five boolean copies.
    // CEP:EVIDENCE: used by test_page_fault_decode_bits_and_round_trip and the policy tests in tests/exn_tests.rs.
    // CEP:SECURITY: No untrusted input passes through this constructor.
    pub fn new(
        protection: bool,
        write: bool,
        user: bool,
        reserved: bool,
        instruction: bool,
    ) -> PageFaultInfo {
        PageFaultInfo {
            protection,
            write,
            user,
            reserved,
            instruction,
        }
    }

    /// Bit 0 (P): protection violation (true) versus page not present (false).
    // CEP:WHAT: Reports the P bit.
    // CEP:WHY: The page-fault dispatcher (design.md 4.2) distinguishes demand-paging not-present faults from protection faults on this bit.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: bit assertions in test_page_fault_decode_bits_and_round_trip.
    // CEP:SECURITY: Read-only view of decoded state.
    pub fn protection(&self) -> bool {
        self.protection
    }

    /// Bit 1 (W/R): write access (true) versus read access (false).
    // CEP:WHAT: Reports the W/R bit.
    // CEP:WHY: Copy-on-write resolution and write-protection delivery depend on the access direction.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: bit assertions in test_page_fault_decode_bits_and_round_trip.
    // CEP:SECURITY: Read-only view of decoded state.
    pub fn write(&self) -> bool {
        self.write
    }

    /// Bit 2 (U/S): user mode (true) versus supervisor mode (false).
    // CEP:WHAT: Reports the U/S bit.
    // CEP:WHY: The delivery policy's mode input and this bit must agree by the frame-builder contract; the accessor exposes the hardware view for that cross-check.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: bit assertions in test_page_fault_decode_bits_and_round_trip.
    // CEP:SECURITY: Read-only view of decoded state.
    pub fn user(&self) -> bool {
        self.user
    }

    /// Bit 3 (RSVD): reserved bit set in a paging-structure entry (true).
    // CEP:WHAT: Reports the RSVD bit.
    // CEP:WHY: A set RSVD bit indicates paging-structure corruption rather than a missing translation; the consumer routes it away from demand paging.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: bit assertions in test_page_fault_decode_bits_and_round_trip.
    // CEP:SECURITY: Read-only view of decoded state.
    pub fn reserved(&self) -> bool {
        self.reserved
    }

    /// Bit 4 (I/D): instruction fetch access (true).
    // CEP:WHAT: Reports the I/D bit.
    // CEP:WHY: Execute-permission delivery differs from data access delivery; the consumer needs the access kind.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: bit assertions in test_page_fault_decode_bits_and_round_trip.
    // CEP:SECURITY: Read-only view of decoded state.
    pub fn instruction(&self) -> bool {
        self.instruction
    }
}

/// The page-fault error-code codec: decode over the modeled five bits,
/// encode as its exact inverse, and the discarded-bits report.
///
/// The modeled bits and their meanings follow Intel 64 and IA-32
/// Architectures Software Developer's Manual, Volume 3, Chapter 6,
/// "Interrupts and Exceptions". Bits 5..31 of the hardware error code are
/// model-unknown: decode masks them, no decoded field carries them, and
/// `unknown_bits` returns them so the caller can detect that information
/// was discarded. Ticket CEP-115 tracks modeling bits 5 and 6
/// (protection-key and enclave violations).
// CEP:WHAT: The stateless codec between raw u32 page-fault error codes and PageFaultInfo.
// CEP:WHY: design.md 3.7 page-fault handling begins with the error code; a codec with a machine-checked inverse (CS-b38) makes the decode the single bit-position authority and prevents silent bit drift between decode and re-encode.
// CEP:STATUS: complete
// CEP:FAILURE: decode and encode are total over every u32 and every PageFaultInfo; no panic path; no value is rejected.
// CEP:ASSUMES: Bits 0..4 modeled per Intel 64 and IA-32 Architectures Software Developer's Manual, Volume 3, Chapter 6, "Interrupts and Exceptions"; bits 5.. are model-unknown and masked (ticket CEP-115); the codec holds no state, so one unit value serves all call sites.
// CEP:COST: O(1) per operation; five bit tests on decode, five ORs on encode.
// CEP:EVIDENCE: test_page_fault_decode_bits_and_round_trip in tests/exn_tests.rs; Kani harness CS-b38 (round trip over every u32 modulo the modeled mask).
// CEP:SECURITY: Untrusted error codes are masked before interpretation; discarded bits are surfaced, never silently dropped.
pub struct PageFaultCodec;

impl PageFaultCodec {
    /// Decodes a hardware page-fault error code into its modeled bits.
    ///
    /// The input is masked with [`MODELED_MASK`] first: bits at and above
    /// [`MODELED_BIT_COUNT`] are model-unknown and do not reach any decoded
    /// field. Every u32 value decodes; the function is total and panic-free.
    // CEP:ID: CS-a102
    // CEP:WHAT: Decodes any u32 page-fault error code to PageFaultInfo over the modeled five bits.
    // CEP:WHY: The kernel page-fault handler (design.md 3.7) receives the raw error code from the hardware frame; one masked, total decode makes every bit meaning explicit and bounds-checked by construction (CIV-REQ-009).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over every u32.
    // CEP:ASSUMES: Modeled bits 0..4 per Intel 64 and IA-32 Architectures Software Developer's Manual, Volume 3, Chapter 6, "Interrupts and Exceptions"; higher bits masked as model-unknown (ticket CEP-115).
    // CEP:COST: O(1); one AND plus five bit tests.
    // CEP:EVIDENCE: test_page_fault_decode_bits_and_round_trip in tests/exn_tests.rs; Kani harness CS-b38.
    // CEP:SECURITY: The mask precedes interpretation, so untrusted high bits cannot masquerade as a modeled bit.
    pub fn decode(code: u32) -> PageFaultInfo {
        let modeled = code & MODELED_MASK;
        PageFaultInfo {
            protection: (modeled & BIT_P) != 0,
            write: (modeled & BIT_W) != 0,
            user: (modeled & BIT_U) != 0,
            reserved: (modeled & BIT_RSVD) != 0,
            instruction: (modeled & BIT_ID) != 0,
        }
    }

    /// Encodes a decoded record back to the error code over the modeled bits.
    ///
    /// Exact inverse of [`decode`](Self::decode) on the modeled five bits:
    /// for every u32 code, `encode(&decode(code))` equals `code &
    /// MODELED_MASK` (Kani harness CS-b38).
    // CEP:ID: CS-a103
    // CEP:WHAT: Encodes PageFaultInfo back to the five-bit error code, the exact inverse of decode.
    // CEP:WHY: The inverse is the mechanical guard against bit-position drift between decode and encode; it also lets the page-fault dispatcher reconstruct synthetic codes for tests and inter-process reports.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over every PageFaultInfo.
    // CEP:ASSUMES: Same bit positions as decode; the result carries only the modeled bits.
    // CEP:COST: O(1); five conditional ORs.
    // CEP:EVIDENCE: test_page_fault_decode_bits_and_round_trip in tests/exn_tests.rs; Kani harness CS-b38.
    // CEP:SECURITY: The output is a plain value; no state is involved.
    pub fn encode(info: &PageFaultInfo) -> u32 {
        let mut code = 0;
        if info.protection {
            code |= BIT_P;
        }
        if info.write {
            code |= BIT_W;
        }
        if info.user {
            code |= BIT_U;
        }
        if info.reserved {
            code |= BIT_RSVD;
        }
        if info.instruction {
            code |= BIT_ID;
        }
        code
    }

    /// Returns the model-unknown bits the codec discards for this code.
    ///
    /// A nonzero result means decode dropped information; the caller must
    /// not act on the dropped bits in this model (ticket CEP-115).
    // CEP:WHAT: Reports the error-code bits at and above MODELED_BIT_COUNT that decode discards.
    // CEP:WHY: Silent information loss is a silent-failure class of its own; exposing the discarded bits keeps the mask honest and gives the page-fault dispatcher a detection point.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over every u32.
    // CEP:ASSUMES: Bits 5..31 are model-unknown by the module assumption; the value is advisory only.
    // CEP:COST: O(1); one AND with the inverted mask.
    // CEP:EVIDENCE: unknown-bit assertions in test_page_fault_decode_bits_and_round_trip; Kani harness CS-b38.
    // CEP:SECURITY: Advisory query; the returned value never feeds a verdict in this model.
    pub fn unknown_bits(code: u32) -> u32 {
        code & !MODELED_MASK
    }
}
