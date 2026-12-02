// CEP:FILE: source/kernel/civ-pci/src/bar.rs
// CEP:WHAT: BAR decode and sizing: the memory/I-O/prefetchable/64-bit classification of raw BAR values, base and size computation from the caller-supplied all-ones read-back, power-of-two and nonzero validation, alignment and decode-space validation, 64-bit pairing across BAR slots, and the bounded BAR set the registry and MSI-X placement consume.
// CEP:WHY: design.md 1.2 PCI resource allocator needs every BAR window decoded and validated before any address is assigned, and design.md 5.3 requires device input to be treated as untrusted; treating the raw value and the size read-back as adversarial (TM-1) with typed rejections keeps a forged BAR from smuggling a non-power-of-two size, an unaligned base, or an unrepresentable window into the resource records (CIV-REQ-009).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: bar_size returns BarSizeZero for an all-zero-masked read-back and BarNotPowerOfTwo for a non-power-of-two size; decode_bar adds MisalignedBar, Bar32BeyondDecode, and BarWindowOverflow; decode_bars adds Bar64Truncated and BadOffset for slot lists that exceed the header window; all arithmetic is checked or wrapping as documented, and every rejection leaves no partial state.
// CEP:ASSUMES: The caller performed the all-ones write and supplies the read-back value for each BAR slot (the model performs no config writes; the port is ticket CEP-129, the address assignment is ticket CEP-130); read-backs are untrusted device input (TM-1); a BAR slot list longer than the header window is a caller error rejected with BadOffset.
// CEP:COST: O(slots) for decode_bars (at most MAX_BAR_SLOTS slots, each O(1)); no allocation, no state.
// CEP:EVIDENCE: BAR decode and sizing tests in source/kernel/civ-pci/tests/pci_bar_tests.rs; Kani harness proof_bar_size_decode_exact in src/proofs.rs.
// CEP:SECURITY: Threat model TM-1 (malicious or buggy device input): forged read-backs are classified into exact typed rejections (zero, non-power-of-two, misaligned, beyond-decode, overflowing) and never silently accepted; a 64-bit BAR at the last slot is rejected truncated instead of decoding the next register as its upper dword.

//! BAR (base address register) decode, sizing, and validation.

use crate::error::PciError;

/// BAR slots a type-0 header owns (offsets 0x10..=0x27).
// CEP:WHAT: The BAR slot count of a type-0 header.
// CEP:WHY: The BAR array bound sizes the decode output and the slot-list bound; one constant keeps the header layout, the set, and the validation consistent (design.md 1.2; standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: decode_bars rejects slot lists longer than this bound with BadOffset.
// CEP:ASSUMES: PCI type-0 header layout.
// CEP:COST: compile-time only; sizes the BarSet array.
// CEP:EVIDENCE: test_bar_list_pairing_and_slot_limit.
pub const BAR_SLOTS_TYPE0: usize = 6;

/// BAR slots a type-1 bridge header owns (offsets 0x10..=0x17).
// CEP:WHAT: The BAR slot count of a type-1 header.
// CEP:WHY: Bridge BARs stop at two slots because 0x18 begins the bus-window registers; the named bound documents why the bridge decode passes fewer probes (design.md 1.2 PCI bridge management; standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; the bound is guidance for callers building probe lists.
// CEP:ASSUMES: PCI type-1 header layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: bridge BAR decode scenarios in tests/pci_bar_tests.rs.
pub const BAR_SLOTS_TYPE1: usize = 2;

/// Bit zero of a BAR value: set means I/O space, clear means memory space.
// CEP:WHAT: The BAR space-type bit.
// CEP:WHY: The memory/I-O split is the first decode decision and the bit also participates in the base mask, so the named constant keeps classification and masking consistent (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition consumed by bar_kind.
// CEP:ASSUMES: PCI BAR layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: BAR classification tests in tests/pci_bar_tests.rs.
pub const BAR_IO_SPACE_BIT: u32 = 0x1;

/// Mask of the BAR memory-type field (bits two to one).
// CEP:WHAT: The BAR memory-type field mask.
// CEP:WHY: The 32-bit versus 64-bit distinction lives in bits two to one; the named mask keeps the classification and its documentation single-sourced (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition consumed by bar_kind.
// CEP:ASSUMES: PCI BAR layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: BAR classification tests in tests/pci_bar_tests.rs.
pub const BAR_TYPE_FIELD_MASK: u32 = 0x6;

/// Value of the memory-type field for a 32-bit memory BAR.
// CEP:WHAT: The 32-bit memory BAR type code.
// CEP:WHY: The decode dispatches this code to BarKind::Memory32, which selects the 32-bit base and size masks and the 4-GB decode check (design.md 1.2).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: PCI BAR layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: BAR classification tests in tests/pci_bar_tests.rs.
pub const BAR_TYPE_32BIT_CODE: u32 = 0x0;

/// Value of the memory-type field for a 64-bit memory BAR (a BAR pair).
// CEP:WHAT: The 64-bit memory BAR type code.
// CEP:WHY: The decode dispatches this code to BarKind::Memory64, which consumes the next slot's dword as the upper half of both base and size (design.md 1.2; the pairing is the Bar64Truncated check).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: PCI BAR layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: pairing tests in tests/pci_bar_tests.rs.
pub const BAR_TYPE_64BIT_CODE: u32 = 0x4;

/// Bit three of a memory BAR value: set means prefetchable.
// CEP:WHAT: The BAR prefetchable bit.
// CEP:WHY: design.md 1.2 resource allocation treats prefetchable windows differently; surfacing the bit decoded (never trusted) keeps that policy possible (TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition consumed by bar_prefetchable.
// CEP:ASSUMES: PCI BAR layout; the bit is meaningful only for memory BARs.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: BAR classification tests in tests/pci_bar_tests.rs.
pub const BAR_PREFETCH_BIT: u32 = 0x8;

/// Address-bit mask of a memory BAR value (bits 31:4).
// CEP:WHAT: The memory BAR base mask.
// CEP:WHY: The low four bits of a memory BAR are flags; masking them before base and size computation is what makes the arithmetic exact (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition consumed by bar_base and bar_size.
// CEP:ASSUMES: PCI BAR layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: sizing tests in tests/pci_bar_tests.rs; proof_bar_size_decode_exact.
pub const BAR_MEM_BASE_MASK: u32 = 0xFFFF_FFF0;

/// Address-bit mask of an I/O BAR value (bits 31:2).
// CEP:WHAT: The I/O BAR base mask.
// CEP:WHY: The low two bits of an I/O BAR are reserved; the named mask keeps the I/O base and size arithmetic exact (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition consumed by bar_base and bar_size.
// CEP:ASSUMES: PCI BAR layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: sizing tests in tests/pci_bar_tests.rs.
pub const BAR_IO_BASE_MASK: u32 = 0xFFFF_FFFC;

/// The 4-GB boundary: a 32-bit memory BAR window must fit below it.
// CEP:WHAT: The 32-bit memory decode ceiling.
// CEP:WHY: A 32-bit BAR cannot decode addresses at or above 4 GB, so a decoded window that crosses the ceiling is rejected (the 4-GB-decode check of design.md 1.2; CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: decode_bar returns Bar32BeyondDecode when base + size exceeds this ceiling.
// CEP:ASSUMES: 32-bit memory BARs address the low 4 GB.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: test_bar_decode_rejects_misaligned_truncated_and_overflow.
pub const MEM32_DECODE_LIMIT: u64 = 1 << 32;

/// Bit width of one BAR dword (the upper half of a 64-bit BAR is a full dword).
// CEP:WHAT: The dword bit width.
// CEP:WHY: The 64-bit combine shifts the upper dword by this width; naming it keeps the pairing arithmetic single-sourced (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: pairing tests in tests/pci_bar_tests.rs.
pub const BAR_DWORD_BITS: u32 = 32;

/// The BAR address-space classification.
///
/// `Io` is a port-space window, `Memory32` a memory window decoded with
/// one dword, and `Memory64` a memory window decoded from a BAR pair
/// (this slot's dword plus the next slot's dword as the upper half).
// CEP:WHAT: The BAR kind classification.
// CEP:WHY: design.md 1.2 resource allocation splits I/O, 32-bit, and 64-bit windows because each has its own masks, pairing rule, and decode limit; one closed classification drives all three (CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: none; total classification from the raw value.
// CEP:ASSUMES: The raw value is untrusted (TM-1); reserved memory-type codes (01b) classify as Memory32, which the address assignment layer must re-check before use (ticket CEP-130).
// CEP:COST: O(1); two tests.
// CEP:EVIDENCE: BAR classification tests in tests/pci_bar_tests.rs.
// CEP:SECURITY: Forged type fields land in a total classification, never an unhandled arm (TM-1).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum BarKind {
    /// I/O port-space BAR (bit zero set).
    Io,
    /// 32-bit memory BAR (single dword).
    Memory32,
    /// 64-bit memory BAR (this slot plus the next slot as upper dword).
    Memory64,
}

/// One decoded BAR window: kind, prefetchability, base, and size.
///
/// The invariants are validated by `decode_bar`: the size is a nonzero
/// power of two, the base is aligned to the size, a 32-bit memory
/// window fits below `MEM32_DECODE_LIMIT`, and a 64-bit window end is
/// representable in u64.
// CEP:WHAT: The validated BAR window structure.
// CEP:WHY: design.md 1.2 resource allocator consumes BAR windows as records; making the invariants type-level (validated at the single construction path) keeps the allocator and the MSI-X placement free of re-derived checks (CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: decode_bar is the fallible producer; the structure itself has no failure path.
// CEP:ASSUMES: Construction only through decode_bar (fields are private); values are untrusted-derived but validated (TM-1).
// CEP:COST: O(1) per method; Copy type, twenty bytes of payload.
// CEP:EVIDENCE: decode tests in tests/pci_bar_tests.rs; proof_msix_table_fits_bar consumes the window.
// CEP:SECURITY: The window is decoded data; a forged BAR can only produce a rejected decode, never an accepted out-of-contract window (TM-1).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct BarRegion {
    kind: BarKind,
    prefetchable: bool,
    base: u64,
    size: u64,
}

impl BarRegion {
    /// The window kind.
    // CEP:WHAT: Returns the BAR kind.
    // CEP:WHY: The allocator and placement branch on the kind; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: decode tests in tests/pci_bar_tests.rs.
    pub const fn kind(&self) -> BarKind {
        self.kind
    }

    /// True for a prefetchable memory window.
    // CEP:WHAT: Returns the prefetchable flag.
    // CEP:WHY: design.md 1.2 resource allocation policy reads it; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Meaningful for memory kinds only.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: decode tests in tests/pci_bar_tests.rs.
    pub const fn prefetchable(&self) -> bool {
        self.prefetchable
    }

    /// The window base address.
    // CEP:WHAT: Returns the decoded base address.
    // CEP:WHY: Placement and window arithmetic read the base; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Aligned to size by the validated construction.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: decode tests in tests/pci_bar_tests.rs.
    pub const fn base(&self) -> u64 {
        self.base
    }

    /// The window size (a nonzero power of two by construction).
    // CEP:WHAT: Returns the decoded size.
    // CEP:WHY: Sizing is the resource allocator's input; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Nonzero power of two by the validated construction.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: decode tests in tests/pci_bar_tests.rs; proof_bar_size_decode_exact.
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// The window end address, or None when base + size is not representable.
    // CEP:WHAT: Computes the exclusive window end with checked arithmetic.
    // CEP:WHY: Window containment checks need the end; the checked form documents that an unrepresentable end fails closed instead of wrapping (standards Law 6).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns None on overflow; never wraps.
    // CEP:ASSUMES: Construction already rejected overflow for memory kinds; the method stays total for direct queries.
    // CEP:COST: O(1); one checked add.
    // CEP:EVIDENCE: decode tests in tests/pci_bar_tests.rs.
    pub const fn end(&self) -> Option<u64> {
        self.base.checked_add(self.size)
    }
}

/// One BAR slot's raw probe: the register value and the all-ones read-back.
///
/// The caller wrote all-ones into the BAR and read the register back
/// (the model performs no writes; ticket CEP-129): `value` is the
/// original register content, `readback` is what the device returned
/// after the write. Both are untrusted device input (TM-1).
// CEP:WHAT: The raw BAR probe pair structure.
// CEP:WHY: The sizing model needs the value and the read-back together; one named pair keeps the caller's probe protocol explicit at the type level (design.md 1.2; TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: none; data structure; the decode validates its content.
// CEP:ASSUMES: The caller performed the all-ones write between the two reads that produced the pair.
// CEP:COST: O(1); Copy type, eight bytes.
// CEP:EVIDENCE: decode tests in tests/pci_bar_tests.rs.
// CEP:SECURITY: Both fields are untrusted device input (TM-1).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct BarProbe {
    /// The BAR register value before the size probe.
    pub value: u32,
    /// The register read-back after the caller wrote all-ones.
    pub readback: u32,
}

impl BarProbe {
    /// Builds a probe pair.
    // CEP:WHAT: Constructs a raw BAR probe pair.
    // CEP:WHY: Tests, proofs, and the port layer build probes; one constructor keeps field order unambiguous.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over all u32 pairs.
    // CEP:ASSUMES: Inputs are untrusted (TM-1).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: decode tests in tests/pci_bar_tests.rs.
    pub const fn new(value: u32, readback: u32) -> Self {
        Self { value, readback }
    }
}

/// The decoded BAR set of one function: at most one region per slot.
///
/// Slot `i` holds a region only when slot `i` starts a BAR (a 64-bit
/// BAR's upper-dword slot stays empty). The set is built only by
/// `decode_bars`, so every stored region passed the full validation.
// CEP:WHAT: The bounded BAR set structure.
// CEP:WHY: design.md 5.1 device registry stores the decoded BARs with the device and the MSI-X placement looks them up by index; a caller-backed fixed array with a count keeps the set allocation-free and bounded (CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: decode_bars is the fallible producer; the structure has no failure path.
// CEP:ASSUMES: Construction only through decode_bars; the array bound is the type-0 slot count.
// CEP:COST: O(1) per lookup; Copy type, one region array plus a count.
// CEP:EVIDENCE: pairing tests in tests/pci_bar_tests.rs.
// CEP:SECURITY: Stored regions are validated; forged probes only produce rejections (TM-1).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BarSet {
    regions: [Option<BarRegion>; BAR_SLOTS_TYPE0],
    count: usize,
}

impl BarSet {
    /// An empty set (the record constructor's starting point).
    // CEP:WHAT: Constructs an empty BAR set.
    // CEP:WHY: DeviceRecord::new starts with no decoded BARs before the probe stage; one constructor keeps the invariant (count zero) explicit.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total constructor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: registry tests in tests/pci_bar_tests.rs.
    pub const fn empty() -> Self {
        Self {
            regions: [None; BAR_SLOTS_TYPE0],
            count: 0,
        }
    }

    /// The number of decoded regions.
    // CEP:WHAT: Returns the live region count.
    // CEP:WHY: Occupancy diagnostics and the registry record read it; pairing with is_empty satisfies the collection-shape contract.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: pairing tests in tests/pci_bar_tests.rs.
    pub const fn count(&self) -> usize {
        self.count
    }

    /// True when no region is decoded.
    // CEP:WHAT: Reports emptiness.
    // CEP:WHY: Pairs with count for the collection-shape contract (clippy len_without_is_empty analog).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: registry tests in tests/pci_bar_tests.rs.
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The region starting at a slot, or None when the slot holds none.
    // CEP:WHAT: Looks up a slot's region.
    // CEP:WHY: The MSI-X placement resolves its BAR index through this lookup; bounds are checked fail-closed (TM-2).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns None for out-of-range slots instead of indexing.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one bounds check and one array read.
    // CEP:EVIDENCE: placement tests in tests/pci_bar_tests.rs.
    pub fn region(&self, slot: usize) -> Option<&BarRegion> {
        if slot >= BAR_SLOTS_TYPE0 {
            return None;
        }
        self.regions[slot].as_ref()
    }

    /// The region starting at a BAR index (BIR), or None when absent.
    // CEP:WHAT: Resolves a BAR index to its region.
    // CEP:WHY: The MSI-X table register names its BAR by index; one resolver keeps the index-to-region mapping single-sourced (design.md 1.2 MSI/MSI-X configuration).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns None for out-of-range indices or consumed upper-dword slots.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: placement tests in tests/pci_bar_tests.rs.
    pub fn bir(&self, bir: u8) -> Option<&BarRegion> {
        self.region(usize::from(bir))
    }
}

/// Classifies a raw BAR value into its kind.
// CEP:WHAT: Decides I/O, 32-bit, or 64-bit from the raw value.
// CEP:WHY: The kind selects the masks, the pairing, and the decode limit; the pure total classifier is the single source (design.md 1.2; TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: none; total over every u32; the reserved 01b code classifies Memory32 and is documented for the assignment layer (CEP-130).
// CEP:ASSUMES: The raw value is untrusted (TM-1).
// CEP:COST: O(1); two tests.
// CEP:EVIDENCE: classification tests in tests/pci_bar_tests.rs.
pub const fn bar_kind(raw: u32) -> BarKind {
    if raw & BAR_IO_SPACE_BIT != 0 {
        BarKind::Io
    } else if raw & BAR_TYPE_FIELD_MASK == BAR_TYPE_64BIT_CODE {
        BarKind::Memory64
    } else {
        BarKind::Memory32
    }
}

/// Reads the prefetchable flag from a raw BAR value (memory BARs only).
// CEP:WHAT: Extracts the prefetchable bit.
// CEP:WHY: The resource-allocation policy for prefetchable windows reads the decoded flag (design.md 1.2; CEP-130 scope note).
// CEP:STATUS: complete
// CEP:FAILURE: none; total over every u32.
// CEP:ASSUMES: The flag is meaningful only for memory BARs; I/O BARs ignore it.
// CEP:COST: O(1); one mask.
// CEP:EVIDENCE: classification tests in tests/pci_bar_tests.rs.
pub const fn bar_prefetchable(raw: u32) -> bool {
    raw & BAR_PREFETCH_BIT != 0
}

/// Computes the BAR base from the raw register value (and upper dword for 64-bit BARs).
// CEP:WHAT: Masks the raw value into the window base.
// CEP:WHY: The base feeds alignment and placement checks; one masked computation keeps flag bits out of addresses (standards Law 7; TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: none; total; the result is validated by decode_bar before any consumer trusts it.
// CEP:ASSUMES: value_hi is the next slot's register for Memory64 and is ignored for the other kinds.
// CEP:COST: O(1); one mask, one shift, one or.
// CEP:EVIDENCE: decode tests in tests/pci_bar_tests.rs.
pub const fn bar_base(kind: BarKind, value_lo: u32, value_hi: u32) -> u64 {
    match kind {
        BarKind::Io => (value_lo & BAR_IO_BASE_MASK) as u64,
        BarKind::Memory32 => (value_lo & BAR_MEM_BASE_MASK) as u64,
        BarKind::Memory64 => {
            ((value_hi as u64) << BAR_DWORD_BITS) | ((value_lo & BAR_MEM_BASE_MASK) as u64)
        }
    }
}

/// Computes the BAR size from the all-ones read-back, validating it.
///
/// The size is the complement of the masked read-back plus one: the
/// device returns its size encoding with every decodable address bit
/// clear. A read-back with every maskable bit clear decodes size zero
/// (`BarSizeZero`); a complement that is not a power of two minus one
/// decodes a non-power-of-two size (`BarNotPowerOfTwo`). All arithmetic
/// is wrapping-free by construction: the masked read-back is checked
/// nonzero before the complement, so the increment cannot carry out.
// CEP:ID: CS-d82
// CEP:WHAT: Computes and validates one BAR size from the size-probe read-back.
// CEP:WHY: design.md 1.2 PCI resource allocator requires exact window sizes, and a forged read-back (TM-1) must fail closed into a typed rejection rather than produce a bogus size the allocator would later honor; the complement-plus-one arithmetic is single-sourced here and pinned exact by Kani (CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: Returns BarSizeZero when the masked read-back is zero and BarNotPowerOfTwo when the computed size has more than one bit set; total over every input pair, never panics.
// CEP:ASSUMES: The read-back pair is untrusted device input (TM-1); readback_hi is the next slot's read-back for Memory64 and is ignored otherwise.
// CEP:COST: O(1); two masks, a shift, an or, a complement, an increment, two tests.
// CEP:EVIDENCE: proof_bar_size_decode_exact; test_bar_size_rejects_zero_and_non_power_two.
// CEP:SECURITY: Non-power-of-two and zero sizes are rejected, so a forged device cannot shape allocator arithmetic (TM-1).
pub fn bar_size(kind: BarKind, readback_lo: u32, readback_hi: u32) -> Result<u64, PciError> {
    let size = match kind {
        BarKind::Io => {
            let masked = readback_lo & BAR_IO_BASE_MASK;
            if masked == 0 {
                return Err(PciError::BarSizeZero);
            }
            u64::from(!masked) + 1
        }
        BarKind::Memory32 => {
            let masked = readback_lo & BAR_MEM_BASE_MASK;
            if masked == 0 {
                return Err(PciError::BarSizeZero);
            }
            u64::from(!masked) + 1
        }
        BarKind::Memory64 => {
            let combined = (u64::from(readback_hi) << BAR_DWORD_BITS)
                | u64::from(readback_lo & BAR_MEM_BASE_MASK);
            if combined == 0 {
                return Err(PciError::BarSizeZero);
            }
            !combined + 1
        }
    };
    if size & size.wrapping_sub(1) != 0 {
        return Err(PciError::BarNotPowerOfTwo);
    }
    Ok(size)
}

/// Decodes one BAR into a validated window.
///
/// Combines `bar_size` and `bar_base` with the decode-space checks
/// and the alignment check, in that order: a 32-bit memory window
/// must fit below `MEM32_DECODE_LIMIT` (`Bar32BeyondDecode`), a 64-bit
/// window end must be representable in u64 (`BarWindowOverflow`), and
/// the base must be aligned to the size (`MisalignedBar`). The
/// decode-space checks precede the alignment check so an adversarial
/// value that is both misaligned and beyond its space is classified
/// by the more fundamental violation; for hardware-legal aligned
/// values the decode-space checks are pure defense in depth (an
/// aligned 32-bit window cannot exceed the 4-GB space by construction).
/// The 64-bit upper dwords arrive as the next slot's pair;
/// `decode_bars` performs the pairing and calls this per BAR.
// CEP:ID: CS-d83
// CEP:WHAT: Decodes and fully validates one BAR window from its value and read-back pair.
// CEP:WHY: design.md 1.2 resource allocator and design.md 5.3 untrusted-input rule require every window to be exact, aligned, and inside its decode space before the allocator trusts it; one validated constructor makes the BarRegion invariants type-level (CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: Propagates BarSizeZero and BarNotPowerOfTwo from the size computation; returns MisalignedBar, Bar32BeyondDecode, or BarWindowOverflow for the respective violations; total, never panics, and constructs nothing on rejection.
// CEP:ASSUMES: The value and read-back pairs are untrusted (TM-1); value_hi/readback_hi are the paired slot's registers for Memory64 and are ignored otherwise.
// CEP:COST: O(1); the size computation plus one modulo and one checked add.
// CEP:EVIDENCE: test_bar_decode_rejects_misaligned_truncated_and_overflow; decode scenarios in tests/pci_bar_tests.rs.
// CEP:SECURITY: Forged 32-bit windows crossing the 4-GB space, 64-bit windows that cannot be represented, and bases with junk in address bits are all rejected (TM-1).
pub fn decode_bar(
    kind: BarKind,
    value_lo: u32,
    value_hi: u32,
    readback_lo: u32,
    readback_hi: u32,
) -> Result<BarRegion, PciError> {
    let size = bar_size(kind, readback_lo, readback_hi)?;
    let base = bar_base(kind, value_lo, value_hi);
    if kind == BarKind::Memory32 && base + size > MEM32_DECODE_LIMIT {
        return Err(PciError::Bar32BeyondDecode);
    }
    if kind == BarKind::Memory64 && base.checked_add(size).is_none() {
        return Err(PciError::BarWindowOverflow);
    }
    if !base.is_multiple_of(size) {
        return Err(PciError::MisalignedBar);
    }
    Ok(BarRegion {
        prefetchable: kind != BarKind::Io && bar_prefetchable(value_lo),
        kind,
        base,
        size,
    })
}

/// Decodes a BAR slot list into a set, pairing 64-bit BARs across slots.
///
/// Each slot classifies from its value; a `Memory64` slot consumes the
/// next slot as its upper dword (`Bar64Truncated` when no next slot
/// exists). A list longer than the type-0 BAR window is a caller error
/// (`BadOffset`: the slots would address registers beyond 0x27). The
/// output set is built completely before it is returned, so a rejection
/// leaves no partial state.
// CEP:ID: CS-d84
// CEP:WHAT: Decodes the full BAR slot list with 64-bit pairing and full validation.
// CEP:WHY: design.md 1.2 PCI enumeration hands the resource allocator one decoded BAR set per function, and the pairing rule (the next dword is the upper half) must be enforced fail-closed so a 64-bit BAR at the last slot cannot silently decode an unrelated register as its upper dword (CIV-REQ-009; TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: Returns BadOffset for slot lists longer than the type-0 window, Bar64Truncated for a 64-bit BAR at the last slot, and propagates every decode rejection; total, never panics, transactional by construction.
// CEP:ASSUMES: The probe list is caller-built from the type-0 or type-1 header layout (bridge lists stop at BAR_SLOTS_TYPE1); unimplemented BARs are filtered by the caller before probing (a zero read-back is a rejection here, not a skip; documented strictness); all inputs are untrusted (TM-1).
// CEP:COST: O(slots); at most MAX_BAR_SLOTS iterations, each O(1); no allocation.
// CEP:EVIDENCE: test_bar_list_pairing_and_slot_limit.
// CEP:SECURITY: Truncated pairs and over-long lists are rejected before any window is produced (TM-1).
pub fn decode_bars(probes: &[BarProbe]) -> Result<BarSet, PciError> {
    if probes.len() > BAR_SLOTS_TYPE0 {
        return Err(PciError::BadOffset);
    }
    let mut regions: [Option<BarRegion>; BAR_SLOTS_TYPE0] = [None; BAR_SLOTS_TYPE0];
    let mut count = 0;
    let mut slot = 0;
    while slot < probes.len() {
        let probe = probes[slot];
        let kind = bar_kind(probe.value);
        if kind == BarKind::Memory64 {
            let next = slot + 1;
            if next >= probes.len() {
                return Err(PciError::Bar64Truncated);
            }
            let upper = probes[next];
            regions[slot] = Some(decode_bar(
                kind,
                probe.value,
                upper.value,
                probe.readback,
                upper.readback,
            )?);
            count += 1;
            slot += 2;
        } else {
            regions[slot] = Some(decode_bar(kind, probe.value, 0, probe.readback, 0)?);
            count += 1;
            slot += 1;
        }
    }
    Ok(BarSet { regions, count })
}
