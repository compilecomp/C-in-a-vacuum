// CEP:FILE: source/kernel/civ-acpi/src/rsdp.rs
// CEP:WHAT: The RSDP (root system description pointer) validator: signature, ACPI 1.0 versus ACPI 2.0-or-later revision dispatch, the revision-dependent checksum over the 20-byte or 36-byte header, and the RSDT and XSDT physical addresses the kernel's table walk starts from.
// CEP:WHY: design.md 1.2 requires an ACPI parser as a motherboard/platform-controller component and design.md 2.1 requires every firmware-provided structure to be validated before use; the RSDP is the first firmware structure the kernel ever consumes in the ACPI path, so its validation is the root of trust for every table address that follows (threat model TM-1: ACPI tables are untrusted firmware data).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: parse_rsdp returns TruncatedHeader when the slice cannot hold the revision's fixed header, BadSignature when the root signature differs, BadRevision for the undefined interim revision, ChecksumFailed when the revision's checksum window does not sum to zero, ZeroAddress for a zero RSDT address, and MissingXsdtAddress when a 2.0-or-later revision declares a zero XSDT address; no path panics.
// CEP:ASSUMES: The RSDP wire layout is the ACPI contract: the eight-byte root signature, the version-one checksum at offset eight, a six-byte OEM identification (uninterpreted), the u8 revision at fifteen, the u32 RSDT address at sixteen, and in the 2.0-or-later form the u32 structure length at twenty, the u64 XSDT address at twenty-four, the extended checksum at thirty-two, and three reserved bytes (uninterpreted). The model applies exactly one checksum per revision: the 20-byte sum for revision zero and the 36-byte sum for the 2.0-or-later form (the extended-checksum window); the real firmware port also validates the legacy 20-byte checksum in the 2.0-or-later path as the ACPI specification requires, which is ticket CEP-126. Revisions of two or greater all dispatch to the 2.0-or-later layout.
// CEP:COST: O(1): fixed-size header checks, two checksum windows of at most 36 bytes, and three field reads; no allocation.
// CEP:EVIDENCE: RSDP scenarios in source/kernel/civ-acpi/tests/acpi_tests.rs (both revisions accepted, every error arm); Kani harness proof_rsdp_validation_fail_closed (CS-e07) proves the exact accept condition over the full 36-byte symbolic space.
// CEP:SECURITY: The RSDP is the root of the firmware-provided table graph (security/threat_model.md TM-1: malicious or buggy firmware input); a forged RSDP is how firmware would redirect the kernel to attacker-chosen table memory, which is why both addresses are validated nonzero and every field is read through the bounds-checked codecs before use (design.md 2.1, CIV-REQ-002).

//! RSDP discovery validation: the root of the ACPI table graph.

use crate::checksum;
use crate::codec::{read_u32_le, read_u64_le};
use crate::error::AcpiError;

/// The eight-byte RSDP root signature.
pub const RSDP_SIG: &[u8; 8] = b"RSD PTR ";
/// Byte offset of the signature field.
pub const RSDP_SIG_OFF: usize = 0;
/// Byte offset of the version-one checksum field.
pub const RSDP_CHECKSUM_OFF: usize = 8;
/// Byte offset of the OEM identification field (uninterpreted).
pub const RSDP_OEM_ID_OFF: usize = 9;
/// Byte offset of the revision field (u8).
pub const RSDP_REV_OFF: usize = 15;
/// Byte offset of the RSDT physical address field (u32).
pub const RSDP_RSDT_OFF: usize = 16;
/// Byte offset of the structure length field in the 2.0-or-later form (u32,
/// uninterpreted by this model beyond the checksum window).
pub const RSDP_LENGTH_OFF: usize = 20;
/// Byte offset of the XSDT physical address field in the 2.0-or-later form
/// (u64).
pub const RSDP_XSDT_OFF: usize = 24;
/// Byte offset of the extended checksum field in the 2.0-or-later form.
pub const RSDP_EXT_CHECKSUM_OFF: usize = 32;
/// The exact size of the ACPI 1.0 RSDP form: the fixed header through the
/// RSDT address.
pub const RSDP_V1_LEN: usize = 20;
/// The exact size of the ACPI 2.0-or-later RSDP form this model consumes.
pub const RSDP_V2_LEN: usize = 36;
/// The ACPI 1.0 revision value (dispatches to the version-one form).
pub const RSDP_REV_ACPI_1_0: u8 = 0;
/// The undefined interim revision value that fails closed (ACPI defines
/// revision zero and the 2.0-or-later family; a firmware writer using the
/// value in between has written a structure the kernel cannot classify).
pub const RSDP_REV_INTERIM: u8 = 1;
/// The smallest 2.0-or-later family revision value.
pub const RSDP_REV_ACPI_2_0: u8 = 2;
/// The zero u32 value used for unreachable codec defaults.
const ZERO_U32: u32 = 0;
/// The zero u64 value used for unreachable codec defaults.
const ZERO_U64: u64 = 0;

/// A validated RSDP: the revision and the physical addresses of the table
/// directories the kernel may walk next.
///
/// In the ACPI 1.0 form the XSDT address is zero by construction and the
/// kernel walks the RSDT; in the 2.0-or-later form both addresses were
/// validated nonzero. OEM fields are checksummed but not interpreted.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Rsdp {
    revision: u8,
    rsdt_address: u32,
    xsdt_address: u64,
}

impl Rsdp {
    /// The RSDP revision as parsed (zero for ACPI 1.0, two or greater for
    /// the 2.0-or-later family).
    // CEP:WHAT: Returns the validated RSDP revision.
    // CEP:WHY: The revision selects which directory the boot integration walks; exposing the raw validated byte keeps that policy decision at the caller.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The value came from a successful parse_rsdp.
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: revision dispatch assertions in the RSDP tests.
    #[inline]
    pub const fn revision(&self) -> u8 {
        self.revision
    }

    /// The validated RSDT physical address (nonzero in every accepted
    /// RSDP).
    // CEP:WHAT: Returns the validated RSDT physical address.
    // CEP:WHY: The boot integration maps this address to fetch the RSDT bytes (ticket CEP-126); the nonzero guarantee is what the address validation exists to provide.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor over a validated value.
    // CEP:ASSUMES: The value came from a successful parse_rsdp.
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: address assertions in the RSDP tests.
    // CEP:SECURITY: The address was validated nonzero precisely because firmware chooses it (threat model TM-1).
    #[inline]
    pub const fn rsdt_address(&self) -> u32 {
        self.rsdt_address
    }

    /// The validated XSDT physical address: nonzero for every accepted
    /// 2.0-or-later RSDP, zero for every accepted ACPI 1.0 RSDP (the form
    /// has no field to read).
    // CEP:WHAT: Returns the XSDT physical address with its per-revision contract.
    // CEP:WHY: The 2.0-or-later boot integration prefers the XSDT; the zero-means-absent contract for the 1.0 form is part of the wire format and is stated here rather than re-derived by callers.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor over a validated value.
    // CEP:ASSUMES: The value came from a successful parse_rsdp.
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: address assertions in the RSDP tests and harness CS-e07.
    #[inline]
    pub const fn xsdt_address(&self) -> u64 {
        self.xsdt_address
    }

    /// True when the RSDP dispatched to the 2.0-or-later family (revision
    /// two or greater).
    // CEP:WHAT: Reports whether the RSDP is in the 2.0-or-later family.
    // CEP:WHY: The dispatch result drives the boot integration's choice between the XSDT and RSDT walks; keeping the predicate next to the data prevents callers from re-deriving the revision dispatch.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over the validated revision.
    // CEP:ASSUMES: The revision came from a successful parse_rsdp.
    // CEP:COST: O(1); one comparison.
    // CEP:EVIDENCE: dispatch assertions in the RSDP tests.
    #[inline]
    pub const fn is_acpi_v2_or_later(&self) -> bool {
        self.revision >= RSDP_REV_ACPI_2_0
    }
}

/// Parses and validates one RSDP image, fail closed on every defect.
///
/// Dispatch is by revision: revision zero validates the 20-byte form
/// (signature, version-one checksum, nonzero RSDT address); revisions of
/// two or greater validate the 36-byte form (signature, 36-byte checksum
/// window, nonzero RSDT address, and a required nonzero XSDT address);
/// revision one is undefined in the dispatch and fails closed. The
/// slice therefore needs at least 20 bytes, and at least 36 whenever the
/// revision is two or greater.
// CEP:ID: CS-d42
// CEP:WHAT: Validates the RSDP with revision dispatch (20-byte or 36-byte checksum window) and address checks, returning the directory addresses.
// CEP:WHY: design.md 2.1 requires firmware structures to be validated before use, and the RSDP is the root of the table graph: every later table address flows from the two values this function returns, so an unvalidated RSDP is an unvalidated system (CIV-REQ-001, CIV-REQ-002; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: TruncatedHeader, BadSignature, BadRevision, ChecksumFailed, ZeroAddress, MissingXsdtAddress in the documented dispatch order; no path panics, and no address is returned unless its validation passed.
// CEP:ASSUMES: The slice begins at the RSDP's first byte; OEM fields and the 2.0-or-later length field are uninterpreted beyond the checksum window; one checksum per revision as documented in the file header.
// CEP:COST: O(1): at most 36 checksum bytes and three field reads.
// CEP:EVIDENCE: RSDP error-arm matrix in tests/acpi_tests.rs; harness CS-e07 proves the exact accept condition over the full 36-byte symbolic space.
// CEP:SECURITY: Firmware chooses every field this function reads (security/threat_model.md TM-1); fail-closed dispatch plus nonzero address checks are the difference between walking firmware-chosen tables and walking attacker-chosen memory.
pub fn parse_rsdp(bytes: &[u8]) -> Result<Rsdp, AcpiError> {
    if bytes.len() < RSDP_V1_LEN {
        return Err(AcpiError::TruncatedHeader);
    }
    if bytes[..RSDP_SIG.len()] != *RSDP_SIG {
        return Err(AcpiError::BadSignature);
    }
    let revision = bytes[RSDP_REV_OFF];
    let rsdt_address = read_u32_le(bytes, RSDP_RSDT_OFF).unwrap_or(ZERO_U32);
    if revision == RSDP_REV_ACPI_1_0 {
        checksum::validate(&bytes[..RSDP_V1_LEN])?;
        if rsdt_address == ZERO_U32 {
            return Err(AcpiError::ZeroAddress);
        }
        return Ok(Rsdp {
            revision,
            rsdt_address,
            xsdt_address: ZERO_U64,
        });
    }
    if revision == RSDP_REV_INTERIM {
        return Err(AcpiError::BadRevision);
    }
    if bytes.len() < RSDP_V2_LEN {
        return Err(AcpiError::TruncatedHeader);
    }
    checksum::validate(&bytes[..RSDP_V2_LEN])?;
    if rsdt_address == ZERO_U32 {
        return Err(AcpiError::ZeroAddress);
    }
    let xsdt_address = read_u64_le(bytes, RSDP_XSDT_OFF).unwrap_or(ZERO_U64);
    if xsdt_address == ZERO_U64 {
        return Err(AcpiError::MissingXsdtAddress);
    }
    Ok(Rsdp {
        revision,
        rsdt_address,
        xsdt_address,
    })
}
