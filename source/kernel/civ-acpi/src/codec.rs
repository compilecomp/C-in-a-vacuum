// CEP:FILE: source/kernel/civ-acpi/src/codec.rs
// CEP:WHAT: Bounds-checked little-endian field codecs (u16, u32, u64 reads and writes at caller offsets) returning Option instead of indexing, so every field access on untrusted table bytes is total.
// CEP:WHY: design.md 1.2 makes the ACPI parser a motherboard/platform-controller component and design.md 2.1 requires every firmware-provided structure to be validated before use; a single Option-returning codec layer is what makes every field read in the crate provably total over arbitrary bytes (threat model TM-1) instead of relying on per-call-site index reasoning that a malformed length field could defeat.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Every codec returns None when the requested field window would cross the slice end (read) or lies outside the slice (write); no codec panics, none can read or write out of bounds, and no default value is ever fabricated.
// CEP:ASSUMES: ACPI table fields are little-endian (the x86-64 firmware contract, not a detection); offsets and widths are caller-supplied and validated against the slice length inside the codec; the codecs carry no table semantics.
// CEP:COST: O(1) per field: one bounds check plus a fixed-width byte copy (two, four, or eight bytes); no allocation, no locks.
// CEP:EVIDENCE: round-trip and out-of-bounds assertions in test_checksum_codec_round_trip_and_error_display in source/kernel/civ-acpi/tests/acpi_tests.rs; harness CS-e06 exercises the checksum path over symbolic bytes.
// CEP:SECURITY: These codecs are the single field-access chokepoint for untrusted firmware bytes (security/threat_model.md TM-1: malicious or buggy firmware input); returning Option keeps the out-of-bounds decision at one audited site per access.

//! Bounds-checked little-endian field codecs for ACPI table bytes.

/// Width of one u16 field in bytes.
pub const U16_BYTES: usize = 2;
/// Width of one u32 field in bytes.
pub const U32_BYTES: usize = 4;
/// Width of one u64 field in bytes.
pub const U64_BYTES: usize = 8;

/// Reads one little-endian u16 at `offset`, or `None` if the field window
/// would cross the end of `bytes`.
// CEP:WHAT: Reads one bounds-checked little-endian u16 field.
// CEP:WHY: A total field read is the precondition for trusting any u16 out of untrusted firmware bytes (design.md 2.1; threat model TM-1); the Option return forces the caller to acknowledge the truncated case instead of indexing on trust.
// CEP:STATUS: complete
// CEP:FAILURE: Returns None when offset plus the field width exceeds the slice length; never panics.
// CEP:ASSUMES: Little-endian field order; the offset is caller-chosen and unvalidated here.
// CEP:COST: O(1): one checked add, one slice window, one fixed two-byte conversion.
// CEP:EVIDENCE: out-of-bounds and round-trip assertions in tests/acpi_tests.rs.
#[inline]
pub fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let window = bytes.get(offset..offset.checked_add(U16_BYTES)?)?;
    Some(u16::from_le_bytes(window.try_into().ok()?))
}

/// Reads one little-endian u32 at `offset`, or `None` if the field window
/// would cross the end of `bytes`.
// CEP:WHAT: Reads one bounds-checked little-endian u32 field.
// CEP:WHY: The u32 is the most common ACPI field width (lengths, addresses, flags); one total reader keeps every length and address access on untrusted bytes auditable at a single site (design.md 2.1; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: Returns None when offset plus the field width exceeds the slice length; never panics.
// CEP:ASSUMES: Little-endian field order; the offset is caller-chosen and unvalidated here.
// CEP:COST: O(1): one checked add, one slice window, one fixed four-byte conversion.
// CEP:EVIDENCE: out-of-bounds and round-trip assertions in tests/acpi_tests.rs.
#[inline]
pub fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let window = bytes.get(offset..offset.checked_add(U32_BYTES)?)?;
    Some(u32::from_le_bytes(window.try_into().ok()?))
}

/// Reads one little-endian u64 at `offset`, or `None` if the field window
/// would cross the end of `bytes`.
// CEP:WHAT: Reads one bounds-checked little-endian u64 field.
// CEP:WHY: XSDT entry addresses are u64; the total reader is what lets the directory parser prove no out-of-bounds access over arbitrary firmware bytes (design.md 2.1; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: Returns None when offset plus the field width exceeds the slice length; never panics.
// CEP:ASSUMES: Little-endian field order; the offset is caller-chosen and unvalidated here.
// CEP:COST: O(1): one checked add, one slice window, one fixed eight-byte conversion.
// CEP:EVIDENCE: out-of-bounds and round-trip assertions in tests/acpi_tests.rs.
#[inline]
pub fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let window = bytes.get(offset..offset.checked_add(U64_BYTES)?)?;
    Some(u64::from_le_bytes(window.try_into().ok()?))
}

/// Writes one little-endian u16 at `offset`, or `None` if the field window
/// lies outside `bytes`.
// CEP:WHAT: Writes one bounds-checked little-endian u16 field.
// CEP:WHY: The codec pair is symmetric so test and harness table construction uses the same audited bounds logic the parsers use to read, keeping the wire layout defined in exactly one place per width.
// CEP:STATUS: complete
// CEP:FAILURE: Returns None when offset plus the field width exceeds the slice length; never panics, never writes out of bounds.
// CEP:ASSUMES: Little-endian field order; the offset is caller-chosen and unvalidated here.
// CEP:COST: O(1): one checked add, one fixed two-byte store.
// CEP:EVIDENCE: round-trip assertions in tests/acpi_tests.rs.
#[inline]
pub fn write_u16_le(bytes: &mut [u8], offset: usize, value: u16) -> Option<()> {
    let window = bytes.get_mut(offset..offset.checked_add(U16_BYTES)?)?;
    window.copy_from_slice(&value.to_le_bytes());
    Some(())
}

/// Writes one little-endian u32 at `offset`, or `None` if the field window
/// lies outside `bytes`.
// CEP:WHAT: Writes one bounds-checked little-endian u32 field.
// CEP:WHY: Test and harness table construction (lengths, addresses, flags) shares the audited bounds logic of the read direction; the wire layout for u32 fields is defined once.
// CEP:STATUS: complete
// CEP:FAILURE: Returns None when offset plus the field width exceeds the slice length; never panics, never writes out of bounds.
// CEP:ASSUMES: Little-endian field order; the offset is caller-chosen and unvalidated here.
// CEP:COST: O(1): one checked add, one fixed four-byte store.
// CEP:EVIDENCE: round-trip assertions in tests/acpi_tests.rs.
#[inline]
pub fn write_u32_le(bytes: &mut [u8], offset: usize, value: u32) -> Option<()> {
    let window = bytes.get_mut(offset..offset.checked_add(U32_BYTES)?)?;
    window.copy_from_slice(&value.to_le_bytes());
    Some(())
}

/// Writes one little-endian u64 at `offset`, or `None` if the field window
/// lies outside `bytes`.
// CEP:WHAT: Writes one bounds-checked little-endian u64 field.
// CEP:WHY: XSDT entry construction in tests and harnesses uses the audited bounds logic of the read direction; the wire layout for u64 fields is defined once.
// CEP:STATUS: complete
// CEP:FAILURE: Returns None when offset plus the field width exceeds the slice length; never panics, never writes out of bounds.
// CEP:ASSUMES: Little-endian field order; the offset is caller-chosen and unvalidated here.
// CEP:COST: O(1): one checked add, one fixed eight-byte store.
// CEP:EVIDENCE: round-trip assertions in tests/acpi_tests.rs.
#[inline]
pub fn write_u64_le(bytes: &mut [u8], offset: usize, value: u64) -> Option<()> {
    let window = bytes.get_mut(offset..offset.checked_add(U64_BYTES)?)?;
    window.copy_from_slice(&value.to_le_bytes());
    Some(())
}
