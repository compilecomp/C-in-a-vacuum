// CEP:FILE: source/kernel/civ-acpi/src/header.rs
// CEP:WHAT: The shared system-description-table (SDT) header validator: the 36-byte layout constants (signature, length, revision, checksum, OEM fields) and the fail-closed parse every XSDT, RSDT, MADT, and FADT table passes through first.
// CEP:WHY: design.md 1.2 requires an ACPI table validator and design.md 2.1 requires every firmware-provided structure to be validated before use; every SDT-shaped table shares this header, so validating slice length, signature, declared length, revision, and the checksum once is what keeps four parsers from re-deriving five checks with four different failure orders (threat model TM-1: ACPI tables are untrusted firmware data).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: parse_sdt_header returns TruncatedHeader for slices shorter than the fixed header, BadSignature on a signature mismatch, BadLength when the declared length is below the header size or beyond the bytes actually provided, BadRevision for a zero revision, and ChecksumFailed when the declared length does not sum to zero; no path panics, and the declared length is bounds-checked before the checksum slice is taken.
// CEP:ASSUMES: The SDT header layout is the ACPI wire contract: 4 signature bytes, a u32 little-endian length at offset four, a u8 revision at offset eight, a u8 checksum at offset nine, and 27 further header bytes (OEM and creator identification) that this model deliberately does not interpret; the declared length counts the whole table including the header; the checksum covers exactly the declared length.
// CEP:COST: O(declared length): fixed header checks plus one checksum pass; no allocation.
// CEP:EVIDENCE: header-defect scenarios in source/kernel/civ-acpi/tests/acpi_tests.rs (wrong signature, short and overlong declared lengths, zero revision, corrupted checksum); harnesses CS-e08 through CS-e10 exercise the path with valid headers over symbolic bodies.
// CEP:SECURITY: The header is the trust gate for every firmware table (security/threat_model.md TM-1); validation order is fixed and documented (slice length, signature, declared length below minimum, declared length beyond the slice, revision, checksum) so a malformed table cannot reach the checksum pass with an out-of-bounds length (design.md 2.1, CIV-REQ-002).

//! The shared 36-byte system-description-table header.

use crate::checksum;
use crate::codec::read_u32_le;
use crate::error::AcpiError;

/// Width of the signature field in bytes.
pub const SIG_LEN: usize = 4;
/// Byte offset of the signature field.
pub const SIG_OFF: usize = 0;
/// Byte offset of the declared table length field (u32, little-endian).
pub const LEN_OFF: usize = 4;
/// Byte offset of the revision field (u8).
pub const REV_OFF: usize = 8;
/// Byte offset of the checksum field (u8, fixup byte for the whole table).
pub const CHECKSUM_OFF: usize = 9;
/// Byte offset of the OEM identification field (six bytes, uninterpreted).
pub const OEM_ID_OFF: usize = 10;
/// Byte offset of the OEM table identification field (eight bytes,
/// uninterpreted).
pub const OEM_TABLE_ID_OFF: usize = 16;
/// The exact fixed header size every SDT-shaped table starts with.
pub const SDT_HEADER_LEN: usize = 36;
/// The zero u32 value used for unreachable codec defaults.
const ZERO_U32: u32 = 0;
/// The revision value no system-description table may carry (ACPI table
/// revisions start at one).
const ZERO_REVISION: u8 = 0;

/// The validated fixed header of one SDT-shaped table.
///
/// Carries the two fields later parsing stages consume: the declared table
/// length and the revision. OEM and creator fields are checksummed but
/// deliberately not interpreted, because the kernel's use of a table does
/// not depend on them (documented model decision, not an omission).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SdtHeader {
    length: u32,
    revision: u8,
}

impl SdtHeader {
    /// The declared total table length in bytes, header included.
    // CEP:WHAT: Returns the validated declared table length.
    // CEP:WHY: Directory and body parsers need the declared extent to compute entry counts and walk bounds; the value has passed the header's own bounds checks before it is exposed.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor over the validated header.
    // CEP:ASSUMES: The value came from a successful parse_sdt_header.
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: length assertions across the parser tests.
    #[inline]
    pub const fn length(&self) -> u32 {
        self.length
    }

    /// The table revision (a u8; SDT revisions start at one).
    // CEP:WHAT: Returns the validated table revision.
    // CEP:WHY: Revision-selects dispatch decisions in later stages and is part of the table contract exposed to callers; the value has passed the nonzero check before it is exposed.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor over the validated header.
    // CEP:ASSUMES: The value came from a successful parse_sdt_header.
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: revision assertions in the RSDP and directory tests.
    #[inline]
    pub const fn revision(&self) -> u8 {
        self.revision
    }
}

/// Parses and validates the fixed header of one SDT-shaped table against
/// the expected `signature`, fail closed on every structural defect.
///
/// Validation order is fixed: the slice must hold the full 36-byte header,
/// the signature must match, the declared length must be at least the
/// header size and must not exceed the bytes actually provided, the
/// revision must be nonzero, and the checksum over exactly the declared
/// length must be zero. Only then is [`SdtHeader`] returned. Table-family
/// minimum lengths beyond the header (MADT, FADT) are the caller's
/// follow-up check, which keeps this function family-neutral.
// CEP:ID: CS-d41
// CEP:WHAT: Validates one SDT header (slice length, signature, declared length, revision, checksum) and returns the length and revision fields.
// CEP:WHY: design.md 2.1 requires every firmware-provided structure to be validated before use, and four parsers in this crate share this exact header shape; one ordered fail-closed implementation is what keeps the checksum slice provably in bounds (the length checks precede the slice) and the failure order observable (standards Law 6; CIV-REQ-002).
// CEP:STATUS: complete
// CEP:FAILURE: TruncatedHeader, BadSignature, BadLength (twice: minimum and beyond-slice), BadRevision, ChecksumFailed in that fixed order; no path panics; a rejected table yields no SdtHeader.
// CEP:ASSUMES: The slice holds the table bytes from the table's first byte; the declared length is the whole table; the signature is a family selector chosen by the caller; OEM fields are uninterpreted beyond the checksum.
// CEP:COST: O(declared length) for the checksum pass; all other checks O(1); no allocation.
// CEP:EVIDENCE: every header-defect arm is asserted in tests/acpi_tests.rs; harnesses CS-e08 through CS-e10 drive the path with valid headers over symbolic table bodies.
// CEP:SECURITY: Firmware bytes are untrusted (security/threat_model.md TM-1); the declared length is treated as hostile until both bounds checks pass, which is what prevents an overlong length from driving an out-of-bounds checksum read.
pub fn parse_sdt_header(table: &[u8], signature: &[u8; SIG_LEN]) -> Result<SdtHeader, AcpiError> {
    if table.len() < SDT_HEADER_LEN {
        return Err(AcpiError::TruncatedHeader);
    }
    if table[SIG_OFF..SIG_LEN] != *signature {
        return Err(AcpiError::BadSignature);
    }
    let length = read_u32_le(table, LEN_OFF).unwrap_or(ZERO_U32);
    if (length as usize) < SDT_HEADER_LEN {
        return Err(AcpiError::BadLength);
    }
    if (length as usize) > table.len() {
        return Err(AcpiError::BadLength);
    }
    let revision = table[REV_OFF];
    if revision == ZERO_REVISION {
        return Err(AcpiError::BadRevision);
    }
    checksum::validate(&table[..length as usize])?;
    Ok(SdtHeader { length, revision })
}
