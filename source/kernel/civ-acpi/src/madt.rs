// CEP:FILE: source/kernel/civ-acpi/src/madt.rs
// CEP:WHAT: The MADT (multiple APIC description table) parser: the shared header plus fixed-field validation (local-APIC address, flags), and the fail-closed, bounded interrupt-structure walk decoding Processor Local APIC, I/O APIC, and Interrupt Source Override entries into caller-provided backing while skipping unknown types.
// CEP:WHY: design.md 1.2 requires the ACPI parser and ACPI table validator, and the MADT is where firmware describes every interrupt controller the kernel must program; walking untrusted entry streams with per-entry fit checks, exact known-type lengths, and alignment validation before one APIC is programmed is the design.md 2.1 validate-before-use mandate on the interrupt path (threat model TM-1: ACPI tables are untrusted firmware data).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Madt::parse returns the shared header arms plus BadLength when the declared length is below the fixed-field area and ZeroAddress for a zero local-APIC address. Madt::entries returns BadLength when an entry's declared length is below the entry-header size or a known type's length differs from its fixed layout, EntryOverrun when an entry extends past the table or the table ends with trailing bytes too few for an entry header, BadAlignment when an I/O-APIC address is not word-aligned, and BackingTooSmall when the backing cannot hold the decoded entries; no path panics, the walk cannot loop forever (each step consumes at least the entry-header size), and an error leaves the backing prefix written so far as diagnostic evidence.
// CEP:ASSUMES: The MADT wire layout is the ACPI contract: the 36-byte SDT header, the u32 local-APIC address at thirty-six, the u32 flags at forty, then a packed sequence of entries, each a one-byte type, a one-byte total length, and a type-specific body; Processor Local APIC entries are exactly eight bytes, I/O APIC entries exactly twelve, Interrupt Source Override entries exactly ten, and every other type is skipped whole under its own declared length. Known-type entries with a nonstandard length fail closed rather than being partially decoded.
// CEP:COST: O(declared length): one header checksum pass plus a single linear walk with one entry-header read per step and constant work per decoded type; no allocation; the number of walk steps is bounded by half the entry area because every step consumes at least the two-byte entry header.
// CEP:EVIDENCE: MADT scenarios in source/kernel/civ-acpi/tests/acpi_tests.rs (decode, skip, and every error arm); Kani harnesses proof_madt_walk_terminates_exact (CS-e09) and proof_ioapic_entries_decoded (CS-e10) prove termination bounds, exact acceptance, unknown-type skipping, alignment rejection, and field preservation over bounded symbolic tables.
// CEP:SECURITY: MADT entries tell the kernel which APIC IDs exist, where I/O APIC registers live, and how IRQs route to global system interrupts (security/threat_model.md TM-1: malicious or buggy firmware input); an unvalidated entry is a direct path to programming attacker-chosen MMIO or losing interrupts, which is why every field read is bounds-checked within its entry before use (design.md 2.1, CIV-REQ-002; the vector-allocation consumption is ticket CEP-127).

//! MADT (APIC) parsing: fixed fields and the interrupt-structure walk.

use crate::codec::{read_u16_le, read_u32_le};
use crate::error::AcpiError;
use crate::header::{parse_sdt_header, SIG_LEN};

/// The MADT signature.
pub const MADT_SIG: &[u8; SIG_LEN] = b"APIC";
/// Byte offset of the local-APIC physical address field (u32).
pub const LOCAL_APIC_ADDR_OFF: usize = 36;
/// Byte offset of the flags field (u32; bit zero is the dual-8259
/// compatibility flag).
pub const MADT_FLAGS_OFF: usize = 40;
/// The exact size of the fixed field area: the SDT header plus the
/// local-APIC address and flags.
pub const MADT_FIXED_LEN: usize = 44;
/// Byte offset where the entry stream begins.
pub const MADT_ENTRY_START: usize = 44;
/// The entry header size: one type byte plus one length byte.
pub const MADT_ENTRY_HEADER_LEN: usize = 2;
/// The Processor Local APIC entry type.
pub const TYPE_LOCAL_APIC: u8 = 0;
/// The I/O APIC entry type.
pub const TYPE_IO_APIC: u8 = 1;
/// The Interrupt Source Override entry type.
pub const TYPE_INT_SRC_OVERRIDE: u8 = 2;
/// The exact Processor Local APIC entry length.
pub const LOCAL_APIC_LEN: usize = 8;
/// The exact I/O APIC entry length.
pub const IO_APIC_LEN: usize = 12;
/// The exact Interrupt Source Override entry length.
pub const INT_SRC_OVERRIDE_LEN: usize = 10;
/// Byte offset of the processor identification field within a Processor
/// Local APIC entry.
pub const LOCAL_APIC_UID_OFF: usize = 2;
/// Byte offset of the local-APIC identifier field within a Processor
/// Local APIC entry.
pub const LOCAL_APIC_ID_OFF: usize = 3;
/// Byte offset of the flags field within a Processor Local APIC entry
/// (bit zero: the processor is enabled).
pub const LOCAL_APIC_FLAGS_OFF: usize = 4;
/// Byte offset of the I/O-APIC identifier field within an I/O APIC entry.
pub const IO_APIC_ID_OFF: usize = 2;
/// Byte offset of the MMIO address field within an I/O APIC entry (u32,
/// required word-aligned).
pub const IO_APIC_ADDR_OFF: usize = 4;
/// Byte offset of the global system interrupt base field within an I/O
/// APIC entry (u32).
pub const IO_APIC_GSI_OFF: usize = 8;
/// Byte offset of the bus source field within an Interrupt Source
/// Override entry.
pub const ISO_BUS_OFF: usize = 2;
/// Byte offset of the source IRQ field within an Interrupt Source
/// Override entry.
pub const ISO_SOURCE_OFF: usize = 3;
/// Byte offset of the global system interrupt field within an Interrupt
/// Source Override entry (u32).
pub const ISO_GSI_OFF: usize = 4;
/// Byte offset of the flags field within an Interrupt Source Override
/// entry (u16).
pub const ISO_FLAGS_OFF: usize = 8;
/// The required I/O-APIC MMIO address alignment.
pub const IO_APIC_ALIGN: u32 = 4;
/// The local-APIC flags bit meaning the processor is enabled.
pub const LOCAL_APIC_ENABLED_BIT: u32 = 1;
/// The MADT flags bit meaning the system also carries dual 8259
/// controllers.
pub const MADT_PCAT_COMPAT_BIT: u32 = 1;
/// The zero u32 value used for unreachable codec defaults.
const ZERO_U32: u32 = 0;
/// The zero u16 value used for unreachable codec defaults.
const ZERO_U16: u16 = 0;

/// One decoded MADT interrupt-structure entry.
///
/// Unknown entry types are skipped during the walk and never appear
/// here. Field semantics follow the ACPI contract; the local-APIC
/// enabled flag and the I/O-APIC word alignment have already been
/// validated or derived by the walk.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MadtEntry {
    /// A Processor Local APIC structure: the processor identification,
    /// the local-APIC identifier, and whether the processor is enabled.
    LocalApic {
        /// Firmware's processor identification.
        processor_uid: u8,
        /// The local-APIC identifier the kernel addresses this CPU by.
        apic_id: u8,
        /// True when the enabled flag bit is set.
        enabled: bool,
    },
    /// An I/O APIC structure: the identifier, the word-aligned MMIO
    /// register-block address, and the global system interrupt base.
    IoApic {
        /// The I/O-APIC identifier.
        id: u8,
        /// The validated word-aligned MMIO address.
        address: u32,
        /// The global system interrupt this APIC's inputs start at.
        gsi_base: u32,
    },
    /// An Interrupt Source Override structure: the bus source, the source
    /// IRQ on that bus, the target global system interrupt, and the
    /// interrupt flags.
    SourceOverride {
        /// The bus the source IRQ lives on (zero means ISA).
        bus: u8,
        /// The source IRQ on that bus.
        source_irq: u8,
        /// The target global system interrupt.
        gsi: u32,
        /// The polarity and trigger-mode flags.
        flags: u16,
    },
}

/// A MADT whose fixed fields validated: the local-APIC address, the
/// flags, and the byte range the entry walk will consume.
///
/// The entry stream itself is validated by [`Madt::entries`], which
/// borrows the same table bytes this handle was parsed from.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Madt<'a> {
    table: &'a [u8],
    local_apic_address: u32,
    flags: u32,
    entry_end: usize,
}

impl<'a> Madt<'a> {
    /// Parses the MADT header and fixed fields, fail closed.
    ///
    /// The shared SDT header validation runs first; the declared length
    /// must cover the fixed field area; and the local-APIC address must
    /// be nonzero, because the kernel programs it on every CPU bring-up.
    // CEP:ID: CS-d44
    // CEP:WHAT: Validates the MADT header and fixed fields (local-APIC address, flags) and returns the walk handle.
    // CEP:WHY: design.md 2.1 requires every firmware structure to be validated before use; splitting the fixed-field validation from the entry walk lets callers reject a structurally broken MADT before allocating walk backing, with the local-APIC address nonzero check guarding the register the kernel must program (CIV-REQ-002; threat model TM-1).
    // CEP:STATUS: complete
    // CEP:FAILURE: the shared header arms plus BadLength (length below the fixed area) and ZeroAddress (zero local-APIC address); no path panics.
    // CEP:ASSUMES: The slice begins at the table's first byte and stays valid for the lifetime of the returned handle; the entry stream is unvalidated at this stage.
    // CEP:COST: O(declared length) for the checksum; constant work for the fixed fields.
    // CEP:EVIDENCE: MADT fixed-field error arms in tests/acpi_tests.rs; harnesses CS-e09 and CS-e10 drive the path with valid fixed fields over symbolic entry streams.
    // CEP:SECURITY: The local-APIC address is firmware-chosen MMIO (security/threat_model.md TM-1); the nonzero check plus the header bounds checks are what make the later walk operate on a validated frame.
    pub fn parse(bytes: &'a [u8]) -> Result<Madt<'a>, AcpiError> {
        let header = parse_sdt_header(bytes, MADT_SIG)?;
        let length = header.length() as usize;
        if length < MADT_FIXED_LEN {
            return Err(AcpiError::BadLength);
        }
        let local_apic_address = read_u32_le(bytes, LOCAL_APIC_ADDR_OFF).unwrap_or(ZERO_U32);
        if local_apic_address == ZERO_U32 {
            return Err(AcpiError::ZeroAddress);
        }
        let flags = read_u32_le(bytes, MADT_FLAGS_OFF).unwrap_or(ZERO_U32);
        Ok(Madt {
            table: bytes,
            local_apic_address,
            flags,
            entry_end: length,
        })
    }

    /// The validated local-APIC physical address (nonzero).
    // CEP:WHAT: Returns the validated local-APIC address.
    // CEP:WHY: The boot integration maps this address to program every CPU's local APIC (ticket CEP-110); the nonzero guarantee is what the parse-time check exists to provide.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor over a validated value.
    // CEP:ASSUMES: The value came from a successful Madt::parse.
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: address assertions in the MADT tests.
    // CEP:SECURITY: Firmware-chosen MMIO validated nonzero (threat model TM-1).
    #[inline]
    pub const fn local_apic_address(&self) -> u32 {
        self.local_apic_address
    }

    /// The MADT flags word.
    // CEP:WHAT: Returns the raw MADT flags word.
    // CEP:WHY: Interrupt routing needs the dual-8259 compatibility decision; exposing the raw word keeps the interpretation with the consumer and the bit predicate below covers the one modeled bit.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The value came from a successful Madt::parse.
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: flag assertions in the MADT tests.
    #[inline]
    pub const fn flags(&self) -> u32 {
        self.flags
    }

    /// True when the system also carries dual 8259 interrupt controllers
    /// (the PC-AT compatibility flag).
    // CEP:WHAT: Reports the dual-8259 compatibility flag.
    // CEP:WHY: The flag selects whether the interrupt router must mask legacy PIC lines; one bit predicate next to the data prevents each consumer from re-deriving the mask.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over the validated flags word.
    // CEP:ASSUMES: Only bit zero is modeled; the remaining bits are consumer domain.
    // CEP:COST: O(1); one mask and comparison.
    // CEP:EVIDENCE: flag assertions in the MADT tests.
    #[inline]
    pub const fn pcat_compat(&self) -> bool {
        self.flags & MADT_PCAT_COMPAT_BIT != ZERO_U32
    }

    /// Walks the interrupt-structure stream, decoding known entry types
    /// into `backing` and skipping unknown types, fail closed on every
    /// malformed entry.
    ///
    /// Each step validates the two-byte entry header (length at least
    /// the header size), the entry's fit inside the table, and for known
    /// types the exact fixed layout (I/O APIC additionally the word
    /// alignment of its MMIO address). The walk terminates exactly at
    /// the declared table end; trailing bytes too few for an entry
    /// header fail closed with [`AcpiError::EntryOverrun`]. Returns the
    /// number of decoded entries written into `backing[0..count]`.
    // CEP:ID: CS-d45
    // CEP:WHAT: Performs the bounded fail-closed MADT entry walk with exact known-type lengths, alignment validation, unknown-type skipping, and caller-backing accounting.
    // CEP:WHY: design.md 2.1 requires firmware structures to be validated before use and design.md 1.2 makes the MADT the interrupt-topology authority; a walk whose every step is bounds-checked and whose termination is bounded (at least the entry-header size consumed per step) is what makes decoding an untrusted stream total (CIV-REQ-001, CIV-REQ-002; threat model TM-1; the decoded entries feed ticket CEP-127).
    // CEP:STATUS: complete
    // CEP:FAILURE: BadLength, EntryOverrun, BadAlignment, BackingTooSmall per the file header; no panic; on error the backing holds exactly the entries decoded before the failing one (documented diagnostic contract, not a success state).
    // CEP:ASSUMES: The table slice is the one this handle was parsed from; the backing is a caller-owned slice of at most the entry-area capacity; unknown entry types are skipped whole under their own declared length.
    // CEP:COST: O(entry area): one linear pass, constant work per step, at most half the entry area in steps.
    // CEP:EVIDENCE: decode, skip, and error-arm matrix in tests/acpi_tests.rs; harnesses CS-e09 (termination and exact acceptance) and CS-e10 (I/O-APIC alignment and field preservation).
    // CEP:SECURITY: Every decoded field indexes or addresses interrupt hardware (security/threat_model.md TM-1); exact known-type lengths are what prevent a short entry from being decoded out of its own bounds, and the alignment check rejects misaligned MMIO before any mapping decision.
    pub fn entries(&self, backing: &mut [MadtEntry]) -> Result<usize, AcpiError> {
        let mut offset = MADT_ENTRY_START;
        let mut written = 0;
        while offset < self.entry_end {
            let remaining = self.entry_end - offset;
            if remaining < MADT_ENTRY_HEADER_LEN {
                return Err(AcpiError::EntryOverrun);
            }
            let region = &self.table[offset..self.entry_end];
            let entry_type = region[0];
            let entry_len = usize::from(region[1]);
            if entry_len < MADT_ENTRY_HEADER_LEN {
                return Err(AcpiError::BadLength);
            }
            if entry_len > remaining {
                return Err(AcpiError::EntryOverrun);
            }
            let decoded = match entry_type {
                TYPE_LOCAL_APIC if entry_len == LOCAL_APIC_LEN => Some(decode_local_apic(region)),
                TYPE_IO_APIC if entry_len == IO_APIC_LEN => Some(decode_io_apic(region)?),
                TYPE_INT_SRC_OVERRIDE if entry_len == INT_SRC_OVERRIDE_LEN => {
                    Some(decode_source_override(region))
                }
                TYPE_LOCAL_APIC | TYPE_IO_APIC | TYPE_INT_SRC_OVERRIDE => {
                    return Err(AcpiError::BadLength)
                }
                _ => None,
            };
            if let Some(entry) = decoded {
                if written == backing.len() {
                    return Err(AcpiError::BackingTooSmall);
                }
                backing[written] = entry;
                written += 1;
            }
            offset += entry_len;
        }
        Ok(written)
    }
}

/// Decodes one Processor Local APIC entry from its fixed layout.
///
/// Precondition (established by the walk's guard): the region is at least
/// [`LOCAL_APIC_LEN`] bytes.
// CEP:WHAT: Decodes the processor identification, local-APIC identifier, and enabled flag from a length-validated entry region.
// CEP:WHY: The local-APIC entries are the CPU bring-up list (ticket CEP-127 consumer); decoding through the bounds-checked codecs under the walk's exact-length guard keeps every field read inside its entry.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over regions satisfying the precondition, and the guard makes the precondition a theorem of the walk.
// CEP:ASSUMES: The region is at least LOCAL_APIC_LEN bytes; the flags field's bit zero is the enabled bit.
// CEP:COST: O(1): two byte loads and one u32 codec read.
// CEP:EVIDENCE: decode assertions in test_madt_walk_decodes_and_skips; harness CS-e09 exercises the type symbolically.
// CEP:SECURITY: Field values are firmware-chosen identifiers consumed downstream as untrusted (threat model TM-1).
fn decode_local_apic(region: &[u8]) -> MadtEntry {
    let flags = read_u32_le(region, LOCAL_APIC_FLAGS_OFF).unwrap_or(ZERO_U32);
    MadtEntry::LocalApic {
        processor_uid: region[LOCAL_APIC_UID_OFF],
        apic_id: region[LOCAL_APIC_ID_OFF],
        enabled: flags & LOCAL_APIC_ENABLED_BIT != ZERO_U32,
    }
}

/// Decodes one I/O APIC entry from its fixed layout, validating the MMIO
/// address alignment.
///
/// Precondition (established by the walk's guard): the region is at least
/// [`IO_APIC_LEN`] bytes.
// CEP:WHAT: Decodes the I/O-APIC identifier, MMIO address, and GSI base, rejecting a non-word-aligned address.
// CEP:WHY: The I/O-APIC MMIO address is where the interrupt controller gets programmed; the alignment requirement comes from the register width, and a misaligned address fails closed before any mapping decision (design.md 2.1; threat model TM-1; consumer ticket CEP-127).
// CEP:STATUS: complete
// CEP:FAILURE: Err(BadAlignment) when the address is not a multiple of IO_APIC_ALIGN; total otherwise.
// CEP:ASSUMES: The region is at least IO_APIC_LEN bytes; the GSI base is consumed verbatim.
// CEP:COST: O(1): two u32 codec reads, one mask check, one byte load.
// CEP:EVIDENCE: alignment assertions in test_madt_rejects_entry_defects; harness CS-e10 proves the exact iff over a symbolic entry.
// CEP:SECURITY: The address is firmware-chosen MMIO; alignment is a structural sanity gate, not an authorization decision (threat model TM-1).
fn decode_io_apic(region: &[u8]) -> Result<MadtEntry, AcpiError> {
    let address = read_u32_le(region, IO_APIC_ADDR_OFF).unwrap_or(ZERO_U32);
    if !address.is_multiple_of(IO_APIC_ALIGN) {
        return Err(AcpiError::BadAlignment);
    }
    let gsi_base = read_u32_le(region, IO_APIC_GSI_OFF).unwrap_or(ZERO_U32);
    Ok(MadtEntry::IoApic {
        id: region[IO_APIC_ID_OFF],
        address,
        gsi_base,
    })
}

/// Decodes one Interrupt Source Override entry from its fixed layout.
///
/// Precondition (established by the walk's guard): the region is at least
/// [`INT_SRC_OVERRIDE_LEN`] bytes.
// CEP:WHAT: Decodes the bus, source IRQ, target GSI, and flags from a length-validated entry region.
// CEP:WHY: Source overrides remap legacy IRQs to global system interrupts; exact decode under the walk's guard is what lets the interrupt router trust the mapping (ticket CEP-127; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: none; total over regions satisfying the precondition.
// CEP:ASSUMES: The region is at least INT_SRC_OVERRIDE_LEN bytes; flag bits are consumer domain.
// CEP:COST: O(1): one u32 codec read, one u16 codec read, two byte loads.
// CEP:EVIDENCE: decode assertions in test_madt_walk_decodes_and_skips.
// CEP:SECURITY: Field values route interrupts and are treated as untrusted downstream (threat model TM-1).
fn decode_source_override(region: &[u8]) -> MadtEntry {
    MadtEntry::SourceOverride {
        bus: region[ISO_BUS_OFF],
        source_irq: region[ISO_SOURCE_OFF],
        gsi: read_u32_le(region, ISO_GSI_OFF).unwrap_or(ZERO_U32),
        flags: read_u16_le(region, ISO_FLAGS_OFF).unwrap_or(ZERO_U16),
    }
}
