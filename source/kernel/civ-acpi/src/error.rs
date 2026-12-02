// CEP:FILE: source/kernel/civ-acpi/src/error.rs
// CEP:WHAT: The closed error taxonomy of the ACPI validation model: truncated slices, signature, revision, checksum, and length defects, sub-entry overruns, missing or zero physical addresses, alignment violations, and undersized caller backing, one typed variant per failure mode of every parser in the crate.
// CEP:WHY: design.md 2.1 mandates that every firmware-provided structure is validated before use, and the bounded-failure law (standards Law 6) requires each rejection to be a named value a caller or proof can match on; one total enum makes every fail-closed path of the RSDP, table-directory, MADT, and FADT parsers nameable instead of a panic or a silent acceptance.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The type itself represents failures; constructing a value has no failure path. Display never panics and never allocates.
// CEP:ASSUMES: The variant set is total over the declared failure modes of this crate's parsers; new failure modes require a new variant plus a registry update (design.md 0.3 completeness rule).
// CEP:COST: O(1) construction; Display is O(message length), longest message 45 bytes (MissingXsdtAddress); no allocation.
// CEP:EVIDENCE: every variant is asserted by at least one scenario in source/kernel/civ-acpi/tests/acpi_tests.rs; display assertions in test_checksum_codec_round_trip_and_error_display.
// CEP:SECURITY: Rejections are the primary defense against malicious or buggy firmware input (security/threat_model.md TM-1): no variant carries table bytes, so a rejected table leaks no firmware content beyond the failure class (design.md CIV-REQ-009); messages are fixed strings.

//! Failure modes of the ACPI table validation model.

use core::fmt;

/// Every failure the ACPI validation model can report.
///
/// No variant indicates a panic path; all are returned values. The set is
/// closed: a new failure mode in a parser requires a new variant here plus a
/// registry update (design.md 0.3 completeness rule). Every variant is
/// reachable from the public API and pinned by at least one adversarial
/// scenario in the test matrix.
// CEP:WHAT: The closed error taxonomy of the ACPI validation model.
// CEP:WHY: One total error enum makes every RSDP, directory, MADT, and FADT rejection nameable at call sites and in proofs, satisfying the bounded-failure law (standards Law 6) and the design.md 2.1 validate-before-use mandate.
// CEP:STATUS: complete
// CEP:FAILURE: none; the type represents failures and has no failure path of its own.
// CEP:ASSUMES: The variant set is total over the declared failure modes of this crate's parsers.
// CEP:COST: O(1) construction; no allocation.
// CEP:EVIDENCE: variant coverage across the scenarios in tests/acpi_tests.rs.
// CEP:SECURITY: Variants leak no firmware table content beyond the failure class (design.md CIV-REQ-009).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum AcpiError {
    /// The byte slice is shorter than the fixed structure being parsed
    /// (RSDP header, SDT header, or a MADT entry header).
    TruncatedHeader,
    /// A signature field does not match the signature the parser requires
    /// (RSDP, RSDT, XSDT, MADT, or FADT).
    BadSignature,
    /// A revision field holds a value outside the parser's supported
    /// revision dispatch (for example the undefined interim RSDP revision,
    /// or a zero revision on a system-description table).
    BadRevision,
    /// The checksum over a structure's declared or fixed length does not
    /// sum to zero modulo the byte domain.
    ChecksumFailed,
    /// A declared length is structurally invalid: shorter than the
    /// structure's minimum, longer than the bytes actually provided, not a
    /// whole multiple of the entry size, or a known MADT entry type whose
    /// length differs from the type's fixed layout.
    BadLength,
    /// A sub-entry extends past the end of its enclosing table, or the
    /// table ends with trailing bytes too few to hold an entry header.
    EntryOverrun,
    /// A version-two-or-later RSDP declares a zero XSDT physical address,
    /// which the revision dispatch requires.
    MissingXsdtAddress,
    /// A physical address the kernel must consume is zero (RSDP RSDT
    /// address, a directory entry, the MADT local-APIC address, or the FADT
    /// PM1a event block base).
    ZeroAddress,
    /// An I/O-APIC MMIO address decoded from a MADT entry is not
    /// word-aligned.
    BadAlignment,
    /// The caller-provided output backing is too small to receive the
    /// entries the walk decoded before it found a malformed one.
    BackingTooSmall,
}

impl fmt::Display for AcpiError {
    // CEP:WHAT: Renders each error variant as a fixed, allocation-free description.
    // CEP:WHY: Boot-time diagnostics need human-readable ACPI rejections without heap formatting (standards 25.3.1 analog); fixed strings keep cost bounded and deterministic.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; Display::fmt is total over all variants and writes into the caller-provided formatter.
    // CEP:ASSUMES: The formatter backend honors the core::fmt contract.
    // CEP:COST: O(length of one fixed message); longest message 45 bytes (MissingXsdtAddress); no allocation, no locks.
    // CEP:EVIDENCE: display assertions in test_checksum_codec_round_trip_and_error_display in tests/acpi_tests.rs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            AcpiError::TruncatedHeader => "byte slice shorter than the fixed structure",
            AcpiError::BadSignature => "table signature mismatch",
            AcpiError::BadRevision => "revision outside the supported dispatch",
            AcpiError::ChecksumFailed => "table checksum does not sum to zero",
            AcpiError::BadLength => "declared length is structurally invalid",
            AcpiError::EntryOverrun => "entry extends past the table end",
            AcpiError::MissingXsdtAddress => "RSDP revision requires a nonzero XSDT address",
            AcpiError::ZeroAddress => "required physical address is zero",
            AcpiError::BadAlignment => "I/O APIC address is not word-aligned",
            AcpiError::BackingTooSmall => "output backing too small for decoded entries",
        };
        f.write_str(message)
    }
}

impl core::error::Error for AcpiError {}
