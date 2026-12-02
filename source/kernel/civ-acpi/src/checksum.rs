// CEP:FILE: source/kernel/civ-acpi/src/checksum.rs
// CEP:WHAT: The ACPI checksum model: the wrapping byte sum of a structure (total over arbitrary slices), the byte that zeroes it, and the validation helper returning Ok or ChecksumFailed.
// CEP:WHY: design.md 1.2 requires an ACPI table validator and design.md 2.1 requires every firmware-provided structure to be validated before use; the checksum is the one integrity mechanism ACPI firmware itself defines, so a wrapping, panic-free, slice-total implementation is the foundation every table parser in this crate stands on (threat model TM-1: ACPI tables are untrusted firmware data).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: validate returns AcpiError::ChecksumFailed for any slice whose byte sum is nonzero modulo the byte domain; the arithmetic functions never fail and never panic on any slice including the empty slice (whose sum is zero by definition).
// CEP:ASSUMES: The ACPI checksum contract: the u8 wrapping sum of every byte of a structure (header first, payload last) is zero on a well-formed structure; the byte domain is 256, so the sum is exact modulo 256 and no intermediate can overflow because the accumulator is u8 with wrapping addition.
// CEP:COST: O(length) per call, one load and one wrapping add per byte, no branches, no allocation; the longest call is over a declared table length bounded by the slice the caller provides.
// CEP:EVIDENCE: total-property and equivalence assertions in test_checksum_codec_round_trip_and_error_display (tests/acpi_tests.rs); Kani harness proof_checksum_total (CS-e06) proves the Ok-iff-zero-sum equivalence and panic freedom over bounded symbolic slices.
// CEP:SECURITY: The checksum is the first integrity gate on firmware bytes (security/threat_model.md TM-1: malicious or buggy device or firmware input); it is deliberately not an authenticity mechanism, which the crate documents: a malicious author can craft a summing-zero table, so the parsers add structural validation on top (design.md 2.1).

//! The ACPI table checksum: wrapping sum, fixup byte, and validation.

use crate::error::AcpiError;

/// The zero accumulator: the sum of the empty slice.
const ZERO_ACC: u8 = 0;

/// Computes the u8 wrapping sum of every byte in `bytes`.
///
/// Total over every slice, including the empty slice (sum zero). The
/// accumulator is a u8 with wrapping addition, so the running sum is the
/// mathematical sum modulo the byte domain and no input length can
/// overflow, panic, or saturate.
// CEP:WHAT: Computes the wrapping u8 sum of a slice, total over arbitrary lengths.
// CEP:WHY: Every table validation in the crate reduces to this one arithmetic kernel; implementing it with a wrapping u8 accumulator makes the modulo-256 domain of the ACPI checksum explicit and panic-free at any length (design.md 2.1; CIV-REQ-001).
// CEP:STATUS: complete
// CEP:FAILURE: none; the function is total over all slices and cannot overflow (wrapping addition over the u8 domain).
// CEP:ASSUMES: The checksum domain is the u8 ring; bytes are untrusted values and each contributes exactly its own value.
// CEP:COST: O(length): one load and one wrapping add per byte; no allocation.
// CEP:EVIDENCE: equivalence assertions in test_checksum_codec_round_trip_and_error_display; harness CS-e06 proves the arithmetic over bounded symbolic slices.
// CEP:SECURITY: Pure function of untrusted bytes; no state, no disclosure (design.md CIV-REQ-009).
#[inline]
pub fn checksum_sum(bytes: &[u8]) -> u8 {
    let mut accumulator: u8 = ZERO_ACC;
    for &byte in bytes {
        accumulator = accumulator.wrapping_add(byte);
    }
    accumulator
}

/// Computes the byte value that makes the wrapping sum of `bytes` zero:
/// the two's-complement negation of [`checksum_sum`].
///
/// Writing this value at a structure's checksum field is the fixup a table
/// constructor performs last. The function is total; for a zero-sum slice
/// the fixup byte is zero.
// CEP:WHAT: Computes the checksum fixup byte (wrapping negation of the slice sum).
// CEP:WHY: Tests and Kani harnesses must construct tables whose checksums are valid by construction; deriving the fixup through the same arithmetic kernel the validator uses keeps the two sides from drifting (CIV-REQ-001).
// CEP:STATUS: complete
// CEP:FAILURE: none; total over all slices.
// CEP:ASSUMES: Same u8-ring domain as checksum_sum; the caller writes the returned byte at the structure's checksum field.
// CEP:COST: O(length), identical to checksum_sum.
// CEP:EVIDENCE: every valid table built in tests/acpi_tests.rs is fixed up through this function; harnesses CS-e06 through CS-e10 do the same.
#[inline]
pub fn checksum_byte(bytes: &[u8]) -> u8 {
    checksum_sum(bytes).wrapping_neg()
}

/// Validates the ACPI checksum contract on `bytes`: Ok when the wrapping
/// byte sum is zero, [`AcpiError::ChecksumFailed`] otherwise.
// CEP:WHAT: Validates that a slice's wrapping byte sum is zero, returning a typed error on failure.
// CEP:WHY: design.md 2.1 makes checksum validation part of validate-before-use for every firmware structure; the typed Ok/Err return is what lets every parser funnel rejections through one error arm instead of ad-hoc booleans (standards Law 6).
// CEP:STATUS: complete
// CEP:FAILURE: Err(AcpiError::ChecksumFailed) when the sum is nonzero; no panic path on any slice.
// CEP:ASSUMES: The caller passes the exact byte range the checksum covers (the declared or fixed structure length); range selection is the parser's contract, not this helper's.
// CEP:COST: O(length), one pass, no allocation.
// CEP:EVIDENCE: checksum-failure scenarios across the parser tests; harness CS-e06 proves the exact Ok-iff-zero-sum condition over bounded symbolic slices.
// CEP:SECURITY: The integrity gate on untrusted firmware bytes (threat model TM-1); documented as integrity-only, not authenticity, with structural validation layered above.
#[inline]
pub fn validate(bytes: &[u8]) -> Result<(), AcpiError> {
    if checksum_sum(bytes) == ZERO_ACC {
        Ok(())
    } else {
        Err(AcpiError::ChecksumFailed)
    }
}
