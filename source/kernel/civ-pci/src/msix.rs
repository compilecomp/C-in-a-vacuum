// CEP:FILE: source/kernel/civ-pci/src/msix.rs
// CEP:WHAT: MSI-X capability model: the bounded capability-list walk from the capabilities pointer (bit-31 terminator, per-step pointer validation, loop detection through the step bound), the message-control and table-offset/BIR decode, and the table's placement validation inside a decoded BAR window with overflow-safe arithmetic.
// CEP:WHY: design.md 1.2 MSI/MSI-X configuration requires the MSI-X table to be located through an untrusted capability chain and validated against the function's decoded BARs before any vector is programmed (the programming itself is the interrupt-subsystem integration, ticket CEP-131); treating every chain value and table register as adversarial (TM-1) with typed rejections and a bounded walk keeps a forged capability chain from looping the kernel or placing the table outside its BAR (CIV-REQ-009).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: find_msix returns Ok(None) for the terminator bit, an empty list, or a chain that ends without an MSI-X capability; BadOffset for a head or next pointer that is zero below the first capability position, misaligned, or pointing into the standard header, and for registers that run past the config space; CapLoopDetected when the walk exceeds the step bound; place_msix_table returns MsixBadBir for a table BAR index with no decoded BAR and MsixOutsideBar when the table does not fit; every arithmetic step is checked and fails closed; never panics.
// CEP:ASSUMES: The capabilities-pointer register at offset 0x34 carries the first capability in its low byte and uses bit 31 of the dword read as the list terminator (model contract); capability headers are (id:8, next:8) with the next value zero ending the list; the walk's step bound equals the number of dword-aligned positions above 0x34 (a chain stepping more than that must revisit a position, so the bound detects every loop); all register values are untrusted device input (TM-1); the BAR set was decoded by the crate's BAR decoder, so its windows are validated.
// CEP:COST: find_msix is O(CAP_WALK_MAX_STEPS) backend reads worst case (at most one per aligned position); decode and placement are O(1); no allocation, no state.
// CEP:EVIDENCE: capability walk and placement tests in source/kernel/civ-pci/tests/pci_msix_tests.rs; Kani harness proof_msix_table_fits_bar in src/proofs.rs.
// CEP:SECURITY: Threat model TM-1 (malicious or buggy device input): a looping capability chain terminates at the step bound with CapLoopDetected instead of hanging the kernel; a forged table register can only produce a rejected placement (bad BIR, outside BAR, overflowing arithmetic), never a table pointer outside the validated window.

//! MSI-X capability discovery and table placement.

use crate::bar::BarSet;
use crate::config::{
    read_dword, read_word, Bdf, PciConfig, CAP_PTR_OFFSET, DWORD_OFFSET_MAX, DWORD_OFFSET_STEP,
};
use crate::error::PciError;

/// Capability-id value of MSI-X.
// CEP:WHAT: The MSI-X capability id.
// CEP:WHY: The walk compares each header's id against this named constant so the discovery is single-sourced (design.md 1.2 MSI/MSI-X configuration; standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition consumed by find_msix.
// CEP:ASSUMES: PCI capability id assignment.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: capability walk tests in tests/pci_msix_tests.rs.
pub const MSI_X_CAP_ID: u8 = 0x11;

/// Bit of the dword read at the capabilities-pointer register that terminates the list (model contract).
// CEP:WHAT: The capability-list terminator bit.
// CEP:WHY: The model's list contract needs the terminator explicit and named; a set bit means the function has no capability list (design.md 1.2 PCIe capability discovery, model contract documented in the crate docs).
// CEP:STATUS: complete
// CEP:FAILURE: find_msix returns Ok(None) when the bit is set.
// CEP:ASSUMES: Model contract on the dword read at CAP_PTR_OFFSET (the hardware port may raise the bit for list-less functions; ticket CEP-129 notes the port's read width).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: capability walk tests in tests/pci_msix_tests.rs.
pub const CAP_LIST_TERMINATOR_BIT: u32 = 1 << 31;

/// Mask of the first-capability pointer inside the dword read at the capabilities-pointer register.
// CEP:WHAT: The capability head-pointer mask.
// CEP:WHY: The pointer is the register's low byte; the named mask keeps the extraction single-sourced (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Model contract on the register packing.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: capability walk tests in tests/pci_msix_tests.rs.
pub const CAP_PTR_VALUE_MASK: u32 = 0xFF;

/// Shift of the next-capability pointer inside a capability-header dword (bits 15:8).
// CEP:WHAT: The next-pointer shift.
// CEP:WHY: A capability header packs (id, next) into the dword's low half; the named shift keeps the walk's extraction single-sourced (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: PCI capability header layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: capability walk tests in tests/pci_msix_tests.rs.
pub const CAP_NEXT_SHIFT: u32 = 8;

/// Mask of one byte inside a capability-header dword.
// CEP:WHAT: The one-byte mask for header fields.
// CEP:WHY: The id and next extractions share the mask; naming it keeps the packing arithmetic consistent (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: capability walk tests in tests/pci_msix_tests.rs.
pub const CAP_BYTE_MASK: u32 = 0xFF;

/// Lowest legal capability position (above the standard header's 0x34 register).
// CEP:WHAT: The first capability position.
// CEP:WHY: Capability headers live in the dword-aligned space above the standard header; the walk rejects pointers at or below this position with BadOffset, keeping forged pointers away from the identity registers (TM-1; standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: find_msix returns BadOffset for a pointer at or below this position.
// CEP:ASSUMES: PCI capability placement rules.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: capability walk tests in tests/pci_msix_tests.rs.
pub const CAP_FIRST_OFFSET: u8 = 0x38;

/// Size of the config space, in bytes.
// CEP:WHAT: The config-space size.
// CEP:WHY: The walk's step bound derives from the space's size; naming it keeps the bound's derivation explicit (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: 256-byte PCI config space.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: capability walk tests in tests/pci_msix_tests.rs.
pub const CONFIG_SPACE_SIZE: u16 = 0x100;

/// Step bound of the capability walk: the number of dword-aligned positions above the standard header.
// CEP:WHAT: The capability walk step bound.
// CEP:WHY: Every followed pointer is aligned and above CAP_FIRST_OFFSET, so a non-repeating walk visits at most this many distinct positions; exceeding the bound proves a revisit and returns CapLoopDetected — the visited-set detection without allocation (design.md 1.2; CIV-REQ-009; TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: find_msix returns CapLoopDetected after this many steps.
// CEP:ASSUMES: Pointers are validated (aligned, above the header) before each hop, so the distinct-position count bounds every legal walk.
// CEP:COST: compile-time only; bounds the walk's loop.
// CEP:EVIDENCE: test_msix_walk_terminates_and_detects_loops.
pub const CAP_WALK_MAX_STEPS: usize = ((CONFIG_SPACE_SIZE - CAP_FIRST_OFFSET as u16) / 4) as usize;

/// Relative offset of the MSI-X message-control register from the capability position (16-bit).
// CEP:WHAT: The message-control relative offset.
// CEP:WHY: The capability's fields sit at fixed relative offsets; naming them keeps the walk's reads single-sourced (design.md 1.2; standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: find_msix returns BadOffset when the register would run past the config space.
// CEP:ASSUMES: MSI-X capability layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: capability walk tests in tests/pci_msix_tests.rs.
pub const MSIX_MESSAGE_CONTROL_OFFSET: u8 = 0x02;

/// Relative offset of the MSI-X table-offset register from the capability position (32-bit).
// CEP:WHAT: The table-offset register's relative offset.
// CEP:WHY: The table's BIR and offset decode from this register; naming it keeps the walk's reads single-sourced (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: find_msix returns BadOffset when the register would run past the config space.
// CEP:ASSUMES: MSI-X capability layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: capability walk tests in tests/pci_msix_tests.rs.
pub const MSIX_TABLE_OFFSET_REGISTER: u8 = 0x04;

/// Mask of the table-size field inside the message-control register (bits 10:0, size minus one).
// CEP:WHAT: The message-control table-size mask.
// CEP:WHY: The field encodes size minus one, so the decode increments; the named mask keeps the field width single-sourced (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition consumed by decode_msix_cap.
// CEP:ASSUMES: MSI-X message-control layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: placement tests in tests/pci_msix_tests.rs.
pub const MSIX_TABLE_SIZE_MASK: u16 = 0x07FF;

/// Bit of the message-control register that masks the whole function's vectors.
// CEP:WHAT: The function-mask bit.
// CEP:WHY: The interrupt-subsystem integration (ticket CEP-131) must respect a set mask before enabling vectors; surfacing the decoded bit keeps that policy possible (design.md 1.2).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: MSI-X message-control layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: placement tests in tests/pci_msix_tests.rs.
pub const MSIX_FUNCTION_MASK_BIT: u16 = 1 << 14;

/// Bit of the message-control register that enables MSI-X operation.
// CEP:WHAT: The MSI-X enable bit.
// CEP:WHY: The vector-programming layer (ticket CEP-131) owns setting the bit; the model documents its position so the decode's provenance is complete.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: MSI-X message-control layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: placement tests in tests/pci_msix_tests.rs.
pub const MSIX_ENABLE_BIT: u16 = 1 << 15;

/// Bytes of one MSI-X table entry.
// CEP:WHAT: The MSI-X entry size.
// CEP:WHY: The table's byte extent is entry count times this size; naming it keeps the placement arithmetic and the interrupt integration (ticket CEP-131) consistent (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: MSI-X table layout (message address, upper address, data, vector control).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: placement tests in tests/pci_msix_tests.rs.
pub const MSIX_ENTRY_SIZE: u64 = 16;

/// Mask of the BAR index (BIR) inside the table-offset register (bits 2:0).
// CEP:WHAT: The table BIR mask.
// CEP:WHY: The table names its BAR by this three-bit index; the named mask keeps the decode and the placement lookup consistent (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: place_msix_table returns MsixBadBir when the indexed BAR holds no decoded region.
// CEP:ASSUMES: MSI-X table-offset layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: placement tests in tests/pci_msix_tests.rs.
pub const MSIX_BIR_MASK: u32 = 0x7;

/// Mask of the table offset inside the table-offset register (bits 31:3).
// CEP:WHAT: The table-offset mask.
// CEP:WHY: The offset's low three bits are the BIR; the named mask keeps the split single-sourced (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: MSI-X table-offset layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: placement tests in tests/pci_msix_tests.rs.
pub const MSIX_TABLE_OFFSET_MASK: u32 = !MSIX_BIR_MASK;

/// One decoded MSI-X capability: table BIR, table offset, entry count, and the function mask.
// CEP:WHAT: The decoded MSI-X capability structure.
// CEP:WHY: design.md 1.2 MSI/MSI-X configuration hands the vector-programming layer (ticket CEP-131) one decoded capability record instead of raw registers; the pure decode keeps the field extractions single-sourced (CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: none; data structure; decode_msix_cap is the total producer and place_msix_table is the fallible consumer.
// CEP:ASSUMES: The registers are untrusted device input (TM-1); the entry count is at least one by decode.
// CEP:COST: O(1) per method; Copy type, sixteen bytes of payload.
// CEP:EVIDENCE: placement tests in tests/pci_msix_tests.rs.
// CEP:SECURITY: Stores decoded fields only; nothing executes from them (TM-1).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MsixCap {
    table_bir: u8,
    table_offset: u64,
    entry_count: u16,
    function_masked: bool,
}

impl MsixCap {
    /// The BAR index the table lives in.
    // CEP:WHAT: Returns the table's BAR index.
    // CEP:WHY: The placement resolves the BAR through this index; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: placement tests in tests/pci_msix_tests.rs.
    pub const fn table_bir(&self) -> u8 {
        self.table_bir
    }

    /// The table's byte offset inside its BAR.
    // CEP:WHAT: Returns the table offset.
    // CEP:WHY: The placement checks the fit; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: placement tests in tests/pci_msix_tests.rs.
    pub const fn table_offset(&self) -> u64 {
        self.table_offset
    }

    /// The table's entry count (the register field plus one).
    // CEP:WHAT: Returns the entry count.
    // CEP:WHY: The vector-programming layer sizes its tables from it; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: At least one by decode.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: placement tests in tests/pci_msix_tests.rs.
    pub const fn entry_count(&self) -> u16 {
        self.entry_count
    }

    /// True when the function's vectors are masked as a whole.
    // CEP:WHAT: Returns the function-mask flag.
    // CEP:WHY: The interrupt integration must respect it before enabling vectors (ticket CEP-131); one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: placement tests in tests/pci_msix_tests.rs.
    pub const fn function_masked(&self) -> bool {
        self.function_masked
    }
}

/// One validated MSI-X table placement: the BAR, its base, and the table base.
// CEP:WHAT: The validated MSI-X table placement structure.
// CEP:WHY: design.md 1.2 MSI/MSI-X configuration requires the table to sit inside its BAR before vectors are programmed; the validated placement record is what the interrupt integration (ticket CEP-131) consumes (CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: place_msix_table is the fallible producer; the structure has no failure path.
// CEP:ASSUMES: Construction only through place_msix_table; the placement was checked to fit.
// CEP:COST: O(1) per method; Copy type, twenty bytes of payload.
// CEP:EVIDENCE: placement tests in tests/pci_msix_tests.rs.
// CEP:SECURITY: The table base is inside the validated BAR window by construction (TM-1).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MsixTable {
    bar_index: u8,
    bar_base: u64,
    table_base: u64,
    entry_count: u16,
}

impl MsixTable {
    /// The BAR index the table was placed in.
    // CEP:WHAT: Returns the placement's BAR index.
    // CEP:WHY: The interrupt integration maps that BAR; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: placement tests in tests/pci_msix_tests.rs.
    pub const fn bar_index(&self) -> u8 {
        self.bar_index
    }

    /// The BAR window's base address.
    // CEP:WHAT: Returns the host BAR base.
    // CEP:WHY: The mapping layer anchors the table mapping at the window base; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: placement tests in tests/pci_msix_tests.rs.
    pub const fn bar_base(&self) -> u64 {
        self.bar_base
    }

    /// The table's absolute base address (BAR base plus table offset).
    // CEP:WHAT: Returns the table's absolute base.
    // CEP:WHY: The vector-programming layer (ticket CEP-131) writes the table at this address; the value was checked representable and inside the window.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Checked at placement.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: placement tests in tests/pci_msix_tests.rs.
    pub const fn table_base(&self) -> u64 {
        self.table_base
    }

    /// The table's entry count.
    // CEP:WHAT: Returns the table's entry count.
    // CEP:WHY: The vector-programming layer sizes its table writes; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: At least one.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: placement tests in tests/pci_msix_tests.rs.
    pub const fn entry_count(&self) -> u16 {
        self.entry_count
    }
}

/// Decodes an MSI-X capability from its message-control and table registers.
// CEP:WHAT: Splits the MSI-X registers into the decoded capability.
// CEP:WHY: design.md 1.2 MSI/MSI-X configuration needs the field decode single-sourced so the entry count (field plus one) and the BIR/offset split cannot drift between the walk and the placement (CIV-REQ-009; TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: none; total over every register pair (the entry count cannot overflow: the masked field is at most 0x7FF, so the increment stays inside u16).
// CEP:ASSUMES: The register pair is untrusted device input (TM-1).
// CEP:COST: O(1); three masks, one shift, one increment, one test.
// CEP:EVIDENCE: placement tests in tests/pci_msix_tests.rs.
pub const fn decode_msix_cap(message_control: u16, table_register: u32) -> MsixCap {
    MsixCap {
        table_bir: (table_register & MSIX_BIR_MASK) as u8,
        table_offset: (table_register & MSIX_TABLE_OFFSET_MASK) as u64,
        entry_count: (message_control & MSIX_TABLE_SIZE_MASK) + 1,
        function_masked: message_control & MSIX_FUNCTION_MASK_BIT != 0,
    }
}

/// Decides whether a table fits inside a BAR window, overflow-safe.
///
/// The table occupies [base + offset, base + offset + len) and the BAR
/// offers [base, base + size). The fit holds exactly when the relative
/// end offset + len is at most size and every address sum is
/// representable; any checked-add failure fails closed to false.
// CEP:WHAT: The pure overflow-safe table-fit predicate.
// CEP:WHY: design.md 1.2 MSI/MSI-X configuration and design.md 5.3 require the placement check exact and panic-free over untrusted inputs; the single predicate is what the placement and the Kani harness pin (CIV-REQ-009; TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: none; total over every quadruple, returning false on any overflow instead of panicking.
// CEP:ASSUMES: All four values are untrusted (TM-1); a BAR window whose own end is unrepresentable never fits anything (fail closed).
// CEP:COST: O(1); three checked adds and two comparisons worst case.
// CEP:EVIDENCE: proof_msix_table_fits_bar; test_msix_table_placement_fits_and_rejects.
// CEP:SECURITY: Overflowing or out-of-window placements classify false, never wrap into the window (TM-1).
pub const fn msix_table_fits(base: u64, size: u64, offset: u64, len: u64) -> bool {
    let table_end = offset.checked_add(len);
    let bar_end = base.checked_add(size);
    match (table_end, bar_end) {
        (Some(relative_end), Some(window_end)) => match base.checked_add(relative_end) {
            Some(absolute_end) => absolute_end <= window_end,
            None => false,
        },
        (None, _) | (_, None) => false,
    }
}

/// Locates the MSI-X capability of one function through the bounded walk.
///
/// Reads the dword at `CAP_PTR_OFFSET`: bit 31 set returns `Ok(None)`
/// (no capability list). Otherwise the low byte is the first position;
/// every followed pointer must be nonzero, above the standard header
/// (`CAP_FIRST_OFFSET`), and dword-aligned, else `BadOffset`. Each step
/// reads a capability-header dword (id in bits 7:0, next in bits 15:8);
/// the MSI-X id returns the decoded capability (reading the
/// message-control word and the table register with bounds-checked
/// offset arithmetic), a zero next pointer ends the walk with
/// `Ok(None)`, and exhausting `CAP_WALK_MAX_STEPS` steps returns
/// `CapLoopDetected` (the chain must have revisited a position).
// CEP:ID: CS-d86
// CEP:WHAT: Walks the untrusted capability chain to the MSI-X capability with pointer validation and loop detection.
// CEP:WHY: design.md 1.2 MSI/MSI-X configuration and PCIe capability discovery require locating MSI-X through device-controlled pointers; the bounded, pointer-validating walk keeps a forged chain from reading the standard header, running past the config space, or looping the kernel (CIV-REQ-009; TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: Returns BadOffset for invalid head or next pointers and for registers past the config space, CapLoopDetected after the step bound, and Ok(None) for every terminating walk without MSI-X; total, never panics.
// CEP:ASSUMES: The read seam is memory-safe and returns untrusted values (TM-1); the step bound equals the distinct aligned positions, so every loop is detected.
// CEP:COST: O(CAP_WALK_MAX_STEPS) seam reads worst case (one per aligned position), each O(1); no allocation, no state.
// CEP:EVIDENCE: test_msix_walk_terminates_and_detects_loops.
// CEP:SECURITY: The walk never trusts a pointer: each hop is validated before the read, and the bound turns a loop into a typed error (TM-1).
pub fn find_msix<C: PciConfig>(cfg: &C, bdf: Bdf) -> Result<Option<MsixCap>, PciError> {
    let head_raw = read_dword(cfg, bdf, CAP_PTR_OFFSET)?;
    if head_raw & CAP_LIST_TERMINATOR_BIT != 0 {
        return Ok(None);
    }
    let mut position = (head_raw & CAP_PTR_VALUE_MASK) as u8;
    if position == 0 {
        return Ok(None);
    }
    if !position.is_multiple_of(DWORD_OFFSET_STEP) || position < CAP_FIRST_OFFSET {
        return Err(PciError::BadOffset);
    }
    for _ in 0..CAP_WALK_MAX_STEPS {
        let header = read_dword(cfg, bdf, position)?;
        let cap_id = (header & CAP_BYTE_MASK) as u8;
        let next = ((header >> CAP_NEXT_SHIFT) & CAP_BYTE_MASK) as u8;
        if cap_id == MSI_X_CAP_ID {
            let control_offset = u16::from(position) + u16::from(MSIX_MESSAGE_CONTROL_OFFSET);
            let message_control = read_word(cfg, bdf, control_offset as u8)?;
            let table_offset = u16::from(position) + u16::from(MSIX_TABLE_OFFSET_REGISTER);
            if table_offset > u16::from(DWORD_OFFSET_MAX) {
                return Err(PciError::BadOffset);
            }
            let table_register = read_dword(cfg, bdf, table_offset as u8)?;
            return Ok(Some(decode_msix_cap(message_control, table_register)));
        }
        if next == 0 {
            return Ok(None);
        }
        if !next.is_multiple_of(DWORD_OFFSET_STEP) || next < CAP_FIRST_OFFSET {
            return Err(PciError::BadOffset);
        }
        position = next;
    }
    Err(PciError::CapLoopDetected)
}

/// Validates the MSI-X table's placement inside the decoded BAR set.
///
/// The table's BAR index must resolve to a decoded region
/// (`MsixBadBir`), and the table's byte extent (entry count times the
/// entry size) must fit inside the region's window with checked
/// arithmetic (`MsixOutsideBar`); the returned placement carries the
/// validated absolute table base.
// CEP:WHAT: Places the decoded MSI-X table inside a validated BAR window.
// CEP:WHY: design.md 1.2 MSI/MSI-X configuration requires the table inside its BAR before vector programming (ticket CEP-131); the placement is the single validated hand-off point to the interrupt subsystem (CIV-REQ-009; TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: Returns MsixBadBir for an unresolved BAR index and MsixOutsideBar when the fit predicate rejects or the table length arithmetic overflows; total, never panics.
// CEP:ASSUMES: The BAR set was produced by the crate's BAR decoder (windows validated); the capability registers are untrusted (TM-1).
// CEP:COST: O(1); one lookup, one checked multiply, the fit predicate, one checked add.
// CEP:EVIDENCE: test_msix_table_placement_fits_and_rejects; proof_msix_table_fits_bar.
// CEP:SECURITY: A forged BIR or offset can only be rejected, never placed outside the window (TM-1).
pub fn place_msix_table(cap: &MsixCap, bars: &BarSet) -> Result<MsixTable, PciError> {
    let region = bars.bir(cap.table_bir()).ok_or(PciError::MsixBadBir)?;
    let length = u64::from(cap.entry_count).checked_mul(MSIX_ENTRY_SIZE);
    let length = match length {
        Some(value) => value,
        None => return Err(PciError::MsixOutsideBar),
    };
    if !msix_table_fits(region.base(), region.size(), cap.table_offset(), length) {
        return Err(PciError::MsixOutsideBar);
    }
    let table_base = match region.base().checked_add(cap.table_offset()) {
        Some(value) => value,
        None => return Err(PciError::MsixOutsideBar),
    };
    Ok(MsixTable {
        bar_index: cap.table_bir(),
        bar_base: region.base(),
        table_base,
        entry_count: cap.entry_count(),
    })
}
