// CEP:FILE: source/kernel/civ-acpi/src/tabledir.rs
// CEP:WHAT: The XSDT and RSDT table-directory parser: signature dispatch (u64 entries for XSDT, u32 entries for RSDT), the shared header validation, the exact whole-multiple entry-area arithmetic, and the nonzero-address extraction into caller-provided backing.
// CEP:WHY: design.md 1.2 requires the ACPI parser and table validator, and the directory is the firmware-indexed list of every table the kernel will trust next; validating the header, the entry-area arithmetic, and every address before one table is fetched is the design.md 2.1 validate-before-use mandate applied to the table graph's second level (threat model TM-1: ACPI tables are untrusted firmware data).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: parse_table_dir returns TruncatedHeader, BadSignature (a signature that is neither RSDT nor XSDT), BadLength (declared length below the header, beyond the slice, or an entry area that is not a whole multiple of the entry size), BadRevision, ChecksumFailed from the shared header, ZeroAddress for any directory entry that is zero, and BackingTooSmall when the caller backing cannot hold the exact entry count; no path panics and no address is written before it is validated.
// CEP:ASSUMES: The directory wire layout is the ACPI contract: the 36-byte SDT header followed by packed entry fields (u64 for XSDT, u32 for RSDT) with no alignment padding, the declared length counting the whole table, and the exact entry count equal to (length minus header) divided by the entry size; RSDT u32 addresses are zero-extended into the u64 output; revision-zero directories fail closed because SDT revisions start at one.
// CEP:COST: O(declared length) for the header checksum plus O(entry count) for extraction; one bounds-checked field read per entry; no allocation.
// CEP:EVIDENCE: directory scenarios in source/kernel/civ-acpi/tests/acpi_tests.rs (both kinds, exact counts, every error arm); Kani harness proof_tabledir_parse_bounded (CS-e08) proves the exact entry-count condition, malformed-length rejection, and panic freedom over a bounded symbolic table.
// CEP:SECURITY: Directory entries are firmware-chosen physical addresses (security/threat_model.md TM-1: malicious or buggy firmware input); a zero or forged entry is how firmware would point the kernel at attacker-controlled table memory, which is why every entry is validated nonzero and the count arithmetic is checked so a crafted length cannot overrun the caller's backing or the table slice (design.md 2.1, CIV-REQ-002).

//! XSDT and RSDT table-directory parsing.

use crate::codec::{read_u32_le, read_u64_le};
use crate::error::AcpiError;
use crate::header::{parse_sdt_header, SDT_HEADER_LEN, SIG_LEN};

/// The RSDT signature (u32 entry fields).
pub const RSDT_SIG: &[u8; SIG_LEN] = b"RSDT";
/// The XSDT signature (u64 entry fields).
pub const XSDT_SIG: &[u8; SIG_LEN] = b"XSDT";
/// The RSDT entry field width in bytes.
pub const RSDT_ENTRY_LEN: usize = 4;
/// The XSDT entry field width in bytes.
pub const XSDT_ENTRY_LEN: usize = 8;
/// The zero u64 value used for unreachable codec defaults.
const ZERO_U64: u64 = 0;
/// The zero address value used for the fail-closed codec default.
const ZERO_ADDR: u64 = 0;

/// Which directory form a table carries.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TableDirKind {
    /// The RSDT: packed u32 entry fields, zero-extended on extraction.
    Rsdt,
    /// The XSDT: packed u64 entry fields.
    Xsdt,
}

/// A parsed table directory: the form and the exact number of entries
/// written into the caller's backing.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TableDirectory {
    kind: TableDirKind,
    entry_count: usize,
}

impl TableDirectory {
    /// The directory form (RSDT or XSDT).
    // CEP:WHAT: Returns the parsed directory kind.
    // CEP:WHY: The kind records which entry width was extracted, which the boot integration needs to know when it later re-reads or logs the directory.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The value came from a successful parse_table_dir.
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: kind assertions in the directory tests.
    #[inline]
    pub const fn kind(&self) -> TableDirKind {
        self.kind
    }

    /// The exact number of entries written into the caller backing: the
    /// declared entry area divided by the entry size, with no remainder
    /// tolerated.
    // CEP:WHAT: Returns the exact decoded entry count.
    // CEP:WHY: The count is the contract the caller uses to index the backing; stating it as exact (a whole-multiple division already validated) prevents off-by-one re-derivation at call sites.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The value came from a successful parse_table_dir.
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: count exactness assertions in the directory tests and harness CS-e08.
    #[inline]
    pub const fn entry_count(&self) -> usize {
        self.entry_count
    }
}

/// Parses one XSDT or RSDT table image and extracts its table addresses
/// into `addresses`, fail closed on every defect.
///
/// The signature selects the form and the entry width; the shared header
/// validation runs next (declared length bounds, revision, checksum); the
/// entry area must be a whole multiple of the entry size, giving the
/// exact entry count; the caller backing must hold that exact count; and
/// every entry must be nonzero. On success the addresses are returned in
/// `addresses[0..count]` in table order, RSDT entries zero-extended.
// CEP:ID: CS-d43
// CEP:WHAT: Validates an XSDT or RSDT and extracts the exact nonzero table-address list into caller backing.
// CEP:WHY: design.md 2.1 requires every firmware structure to be validated before use, and the directory is the firmware's index of what the kernel will parse next; exact-count, whole-multiple arithmetic plus per-entry nonzero validation is what makes the extraction total and the resulting address list trustworthy (CIV-REQ-001, CIV-REQ-002; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: the documented error arms in fixed order; no panic, no write into the backing before the BackingTooSmall check, and every written address was validated nonzero first.
// CEP:ASSUMES: The slice begins at the table's first byte; the declared length bounds the entry area exactly; RSDT addresses zero-extend into u64 output; the caller backing is a plain u64 slice the parser borrows for the call.
// CEP:COST: O(declared length) checksum plus O(count) extraction with one checked field read per entry; the entry loop's offset advances by the entry size and stays within the validated length.
// CEP:EVIDENCE: directory error-arm and exact-count matrix in tests/acpi_tests.rs; harness CS-e08 proves count exactness and malformed-length rejection over a bounded symbolic XSDT.
// CEP:SECURITY: Every extracted value is a firmware-chosen physical address (security/threat_model.md TM-1); the whole-multiple length check exists so a crafted length cannot make the entry loop read past the validated table or write past the backing.
pub fn parse_table_dir(table: &[u8], addresses: &mut [u64]) -> Result<TableDirectory, AcpiError> {
    if table.len() < SDT_HEADER_LEN {
        return Err(AcpiError::TruncatedHeader);
    }
    let mut signature = [0u8; SIG_LEN];
    signature.copy_from_slice(&table[..SIG_LEN]);
    let (kind, entry_size) = if signature == *RSDT_SIG {
        (TableDirKind::Rsdt, RSDT_ENTRY_LEN)
    } else if signature == *XSDT_SIG {
        (TableDirKind::Xsdt, XSDT_ENTRY_LEN)
    } else {
        return Err(AcpiError::BadSignature);
    };
    let header = parse_sdt_header(table, &signature)?;
    let entry_area = (header.length() as usize).saturating_sub(SDT_HEADER_LEN);
    if !entry_area.is_multiple_of(entry_size) {
        return Err(AcpiError::BadLength);
    }
    let entry_count = entry_area / entry_size;
    if entry_count > addresses.len() {
        return Err(AcpiError::BackingTooSmall);
    }
    let mut offset = SDT_HEADER_LEN;
    let mut index = 0;
    while index < entry_count {
        let address = match kind {
            TableDirKind::Rsdt => u64::from(read_u32_le(table, offset).unwrap_or(0)),
            TableDirKind::Xsdt => read_u64_le(table, offset).unwrap_or(ZERO_ADDR),
        };
        if address == ZERO_U64 {
            return Err(AcpiError::ZeroAddress);
        }
        addresses[index] = address;
        index += 1;
        offset += entry_size;
    }
    Ok(TableDirectory { kind, entry_count })
}
