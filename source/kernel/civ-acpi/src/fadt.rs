// CEP:FILE: source/kernel/civ-acpi/src/fadt.rs
// CEP:WHAT: The FADT (fixed ACPI description table) minimal-field validator: the shared header, the kernel-required fields (SCI interrupt, the power-management event-block base addresses, and the reset-register presence flags), each bounds-checked against the declared length, plus the reset-register-support consistency check.
// CEP:WHY: design.md 1.2 requires the ACPI table validator and design.md 2.1 requires every firmware-provided structure to be validated before use; the FADT carries the interrupt line the power manager listens on, the register blocks it programs, and the reset-register contract the reboot path trusts, so each field is read only after the declared length proves it exists (threat model TM-1: ACPI tables are untrusted firmware data).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: parse_fadt returns the shared header arms (TruncatedHeader, BadSignature, BadLength for a length below the header or beyond the slice, BadRevision, ChecksumFailed), BadLength when the declared length is below the kernel's minimal field set or the reset flag claims a register the declared length does not carry, and ZeroAddress for a zero PM1a event-block base; no path panics.
// CEP:ASSUMES: The FADT wire layout is the ACPI contract: the 36-byte SDT header, the u16 SCI interrupt at forty-four, the u32 PM1a and PM1b event-block bases at forty-eight and fifty-two, the u32 flags at one hundred twelve with bit ten marking reset-register support, and (when supported) the reset register and its value ending at one hundred twenty-nine. The kernel's minimal contract is the field set through the flags word (a declared length of one hundred sixteen or more); an ACPI 1.0 FADT, whose form ends earlier, therefore fails closed here as insufficient rather than malformed, and the broader per-version field coverage is ticket CEP-128. The PM1b block may legitimately be absent (zero); the PM1a block may not.
// CEP:COST: O(declared length) for the checksum plus constant field reads; no allocation.
// CEP:EVIDENCE: FADT scenarios in source/kernel/civ-acpi/tests/acpi_tests.rs (field decode, every error arm, and the reset-register consistency arm).
// CEP:SECURITY: FADT fields are firmware-chosen interrupt and register configuration (security/threat_model.md TM-1: malicious or buggy firmware input); reading each field only after its bounds check is what keeps a truncated FADT from being interpreted as containing a zeroed SCI line or a forged reset register (design.md 2.1, CIV-REQ-002).

//! FADT minimal-field validation.

use crate::codec::{read_u16_le, read_u32_le};
use crate::error::AcpiError;
use crate::header::{parse_sdt_header, SIG_LEN};

/// The FADT signature.
pub const FADT_SIG: &[u8; SIG_LEN] = b"FACP";
/// Byte offset of the SCI interrupt field (u16).
pub const SCI_INTERRUPT_OFF: usize = 44;
/// Byte offset of the PM1a event-register-block base address (u32).
pub const PM1A_EVT_OFF: usize = 48;
/// Byte offset of the PM1b event-register-block base address (u32).
pub const PM1B_EVT_OFF: usize = 52;
/// Byte offset of the flags word (u32).
pub const FADT_FLAGS_OFF: usize = 112;
/// The kernel's minimal declared length: through the flags word.
pub const FADT_MIN_LEN: usize = 116;
/// The end of the reset register and reset value fields, which must be
/// carried whenever the flags word claims reset-register support.
pub const RESET_REG_END: usize = 129;
/// The flags-word bit marking that the reset register is supported.
pub const RESET_REG_SUP_BIT: u32 = 1 << 10;
/// The zero u32 value used for unreachable codec defaults.
const ZERO_U32: u32 = 0;
/// The zero u16 value used for unreachable codec defaults.
const ZERO_U16: u16 = 0;

/// A FADT whose kernel-required fields validated.
///
/// The four carried fields are the ones the kernel consumes: the SCI
/// interrupt number, both power-management event-block bases (PM1b may
/// be zero by contract), and the flags word with its modeled
/// reset-register-support bit.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Fadt {
    sci_interrupt: u16,
    pm1a_evt_blk: u32,
    pm1b_evt_blk: u32,
    flags: u32,
}

impl Fadt {
    /// The SCI interrupt number (the global system interrupt the
    /// power-management events arrive on).
    // CEP:WHAT: Returns the validated SCI interrupt number.
    // CEP:WHY: The interrupt subsystem must program the SCI line before power management works (ticket CEP-127 consumer); the field was bounds-checked against the declared length before it was read.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor over a validated value.
    // CEP:ASSUMES: The value came from a successful parse_fadt.
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: field assertions in the FADT tests.
    #[inline]
    pub const fn sci_interrupt(&self) -> u16 {
        self.sci_interrupt
    }

    /// The PM1a event-register-block base address (nonzero in every
    /// accepted FADT).
    // CEP:WHAT: Returns the validated PM1a event-block base.
    // CEP:WHY: The power manager programs this register block; the nonzero guarantee is what the ZeroAddress validation exists to provide.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor over a validated value.
    // CEP:ASSUMES: The value came from a successful parse_fadt.
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: field assertions in the FADT tests.
    // CEP:SECURITY: Firmware-chosen register base validated nonzero (threat model TM-1).
    #[inline]
    pub const fn pm1a_evt_blk(&self) -> u32 {
        self.pm1a_evt_blk
    }

    /// The PM1b event-register-block base address (zero means the system
    /// has no secondary event block, which the ACPI contract permits).
    // CEP:WHAT: Returns the PM1b event-block base with its zero-means-absent contract.
    // CEP:WHY: The secondary block is optional in the wire contract; stating the zero convention here keeps the consumer from misreading an absent block as a forged one.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The value came from a successful parse_fadt.
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: field assertions in the FADT tests.
    #[inline]
    pub const fn pm1b_evt_blk(&self) -> u32 {
        self.pm1b_evt_blk
    }

    /// The raw flags word.
    // CEP:WHAT: Returns the raw FADT flags word.
    // CEP:WHY: Several flags are platform-policy domain; exposing the word keeps interpretation with the consumer while the modeled bit has its own predicate below.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The value came from a successful parse_fadt; only bit ten is modeled here.
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: flag assertions in the FADT tests.
    #[inline]
    pub const fn flags(&self) -> u32 {
        self.flags
    }

    /// True when the flags word claims reset-register support, in which
    /// case parse_fadt has already verified the declared length carries
    /// the register and its value.
    // CEP:WHAT: Reports the modeled reset-register-support flag.
    // CEP:WHY: The reboot path trusts this bit to decide whether the FADT reset register may be used; pairing the predicate with the parse-time length consistency check is what makes the claim auditable in one place.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over the validated flags word.
    // CEP:ASSUMES: Only the support bit is modeled; the register layout itself is ticket CEP-128 follow-on coverage.
    // CEP:COST: O(1); one mask and comparison.
    // CEP:EVIDENCE: reset-flag assertions in the FADT tests.
    #[inline]
    pub const fn reset_register_supported(&self) -> bool {
        self.flags & RESET_REG_SUP_BIT != ZERO_U32
    }
}

/// Parses the kernel's minimal FADT field set, fail closed on every
/// defect.
///
/// The shared SDT header validation runs first; the declared length must
/// cover the minimal field set (the flags word at its end); the PM1a
/// event-block base must be nonzero; and when the flags word claims
/// reset-register support the declared length must also carry the reset
/// register and its value. The fields are read only after the length
/// proof, so a truncated table can never be interpreted as carrying
/// zeroed configuration.
// CEP:ID: CS-d46
// CEP:WHAT: Validates the FADT header and the kernel-required fields with declared-length bounds checks and the reset-register consistency check.
// CEP:WHY: design.md 2.1 requires every firmware structure to be validated before use; the FADT's SCI line, PM bases, and reset contract are directly programmed by the kernel, so each is read under a length proof and the primary base is additionally validated nonzero (CIV-REQ-001, CIV-REQ-002; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: the documented arms in fixed order (header arms, minimal-length BadLength, ZeroAddress for PM1a, BadLength when the reset flag outruns the declared length); no path panics.
// CEP:ASSUMES: The slice begins at the table's first byte; the minimal field set ends at the flags word; the reset register region ends at RESET_REG_END when claimed.
// CEP:COST: O(declared length) checksum plus constant field reads.
// CEP:EVIDENCE: FADT error-arm matrix and field assertions in tests/acpi_tests.rs.
// CEP:SECURITY: Firmware chooses the SCI line, the PM bases, and the reset contract (security/threat_model.md TM-1); the bounds-before-read discipline is the whole point of this parser.
pub fn parse_fadt(bytes: &[u8]) -> Result<Fadt, AcpiError> {
    let header = parse_sdt_header(bytes, FADT_SIG)?;
    let length = header.length() as usize;
    if length < FADT_MIN_LEN {
        return Err(AcpiError::BadLength);
    }
    let sci_interrupt = read_u16_le(bytes, SCI_INTERRUPT_OFF).unwrap_or(ZERO_U16);
    let pm1a_evt_blk = read_u32_le(bytes, PM1A_EVT_OFF).unwrap_or(ZERO_U32);
    let pm1b_evt_blk = read_u32_le(bytes, PM1B_EVT_OFF).unwrap_or(ZERO_U32);
    let flags = read_u32_le(bytes, FADT_FLAGS_OFF).unwrap_or(ZERO_U32);
    if pm1a_evt_blk == ZERO_U32 {
        return Err(AcpiError::ZeroAddress);
    }
    if flags & RESET_REG_SUP_BIT != ZERO_U32 && length < RESET_REG_END {
        return Err(AcpiError::BadLength);
    }
    Ok(Fadt {
        sci_interrupt,
        pm1a_evt_blk,
        pm1b_evt_blk,
        flags,
    })
}
