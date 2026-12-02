// CEP:FILE: source/kernel/civ-pci/src/bridge.rs
// CEP:WHAT: Type-1 bridge decode and bus-tree validation: the primary/secondary/subordinate bus-number triple rule, parent containment, the memory and I/O window decode with their granularity limits, and the bounded validation of a collected bridge list (pairwise window overlap, parent-chain cycles, containment), with the recursion flattened to iteration.
// CEP:WHY: design.md 1.2 PCI bridge management and bus enumeration require a bus tree whose secondary windows never overlap, never cycle, and stay inside their parents' windows before the resource allocator programs them (design.md 1.2 PCI resource allocator, ticket CEP-130); treating the collected bridge records as untrusted device input (TM-1) with typed rejections keeps a forged topology out of the allocator (CIV-REQ-009).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: validate_bus_triple returns BridgeWindowInvalid unless primary < secondary <= subordinate; decode functions are total (a disabled window decodes closed, never an error); validate_bridge_tree returns BridgeWindowInvalid for out-of-bounds parent indices and containment violations, BridgeOverlap for overlapping secondary windows, and BridgeCycleDetected when a parent chain exceeds the list length; the walk is iterative and bounded, never recursive, never panicking.
// CEP:ASSUMES: Bridge records are caller-collected from type-1 headers (the scan path is config::scan_function plus the type-1 register reads); parent links are caller-assigned indices into the same collected list; the memory and I/O window registers are untrusted (TM-1); the walk's cycle bound is the list length, so a chain longer than the list must revisit a record.
// CEP:COST: validate_bus_triple and the window decodes are O(1); validate_bridge_tree is O(n^2) over the collected list for the pairwise overlap check plus O(n^2) worst case for the bounded parent walks, with n the list length (bounded by the caller's backing); no allocation, no state beyond the slice.
// CEP:EVIDENCE: bridge window and tree tests in source/kernel/civ-pci/tests/pci_bridge_tests.rs; Kani harness proof_bridge_window_containment in src/proofs.rs.
// CEP:SECURITY: Threat model TM-1 (malicious or buggy device input): forged bus triples, overlapping secondary windows, and cyclic parent chains are rejected with typed errors instead of reaching the bus walk or the allocator; a cycle cannot hang the validator because the walk is bounded by the list length.

//! Type-1 bridge windows and the collected bus-tree validation.

use crate::config::Bdf;
use crate::error::PciError;

/// Register offset of the primary bus number (type-1 header).
// CEP:WHAT: The primary-bus register offset.
// CEP:WHY: Named offsets keep the bridge register reads single-sourced for the collection layer (design.md 1.2 PCI bridge management; standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: PCI type-1 header layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: bridge tests in tests/pci_bridge_tests.rs.
pub const BRIDGE_PRIMARY_BUS_OFFSET: u8 = 0x18;

/// Register offset of the secondary bus number (type-1 header).
// CEP:WHAT: The secondary-bus register offset.
// CEP:WHY: Named offsets keep the bridge register reads single-sourced (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: PCI type-1 header layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: bridge tests in tests/pci_bridge_tests.rs.
pub const BRIDGE_SECONDARY_BUS_OFFSET: u8 = 0x19;

/// Register offset of the subordinate bus number (type-1 header).
// CEP:WHAT: The subordinate-bus register offset.
// CEP:WHY: Named offsets keep the bridge register reads single-sourced (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: PCI type-1 header layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: bridge tests in tests/pci_bridge_tests.rs.
pub const BRIDGE_SUBORDINATE_BUS_OFFSET: u8 = 0x1A;

/// Register offset of the I/O base byte (type-1 header).
// CEP:WHAT: The I/O base register offset.
// CEP:WHY: The I/O window decode reads the capability and address nibble from this byte (design.md 1.2; standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: PCI type-1 header layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: bridge window tests in tests/pci_bridge_tests.rs.
pub const BRIDGE_IO_BASE_OFFSET: u8 = 0x1C;

/// Register offset of the I/O limit byte (type-1 header).
// CEP:WHAT: The I/O limit register offset.
// CEP:WHY: The I/O window decode reads the limit nibble from this byte (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: PCI type-1 header layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: bridge window tests in tests/pci_bridge_tests.rs.
pub const BRIDGE_IO_LIMIT_OFFSET: u8 = 0x1D;

/// Register offset of the memory window base (type-1 header, 16-bit).
// CEP:WHAT: The memory-base register offset.
// CEP:WHY: The memory window decode starts at this named register (design.md 1.2; standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: PCI type-1 header layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: bridge window tests in tests/pci_bridge_tests.rs.
pub const BRIDGE_MEM_BASE_OFFSET: u8 = 0x20;

/// Register offset of the memory window limit (type-1 header, 16-bit).
// CEP:WHAT: The memory-limit register offset.
// CEP:WHY: The memory window decode ends at this named register (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: PCI type-1 header layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: bridge window tests in tests/pci_bridge_tests.rs.
pub const BRIDGE_MEM_LIMIT_OFFSET: u8 = 0x22;

/// Register offset of the I/O base upper 16 bits (type-1 header).
// CEP:WHAT: The I/O base-upper register offset.
// CEP:WHY: The 32-bit I/O window combines this register with the base nibble; naming it keeps the decode's provenance explicit (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: PCI type-1 header layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: bridge window tests in tests/pci_bridge_tests.rs.
pub const BRIDGE_IO_BASE_UPPER_OFFSET: u8 = 0x30;

/// Register offset of the I/O limit upper 16 bits (type-1 header).
// CEP:WHAT: The I/O limit-upper register offset.
// CEP:WHY: The 32-bit I/O window combines this register with the limit nibble (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: PCI type-1 header layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: bridge window tests in tests/pci_bridge_tests.rs.
pub const BRIDGE_IO_LIMIT_UPPER_OFFSET: u8 = 0x32;

/// Implemented bits of a memory base/limit register (bits 15:4 carry address bits 31:20).
// CEP:WHAT: The memory window register mask.
// CEP:WHY: The low four register bits are reserved; masking them is what gives the memory window its 1 MB granularity (design.md 1.2; standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition consumed by decode_memory_window.
// CEP:ASSUMES: PCI type-1 memory window layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: test_bridge_windows_decode_granularity_and_triplet.
pub const BRIDGE_MEM_REG_MASK: u16 = 0xFFF0;

/// Right shift from the memory window register to the address (register bits 15:4 map to address bits 31:20).
// CEP:WHAT: The memory window register-to-address shift.
// CEP:WHY: The shift is the granularity (1 MB) and the base/limit arithmetic must share it exactly (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: PCI type-1 memory window layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: test_bridge_windows_decode_granularity_and_triplet.
pub const BRIDGE_MEM_REG_SHIFT: u32 = 16;

/// Fill bits of the memory window limit (the low 20 address bits decode as all ones).
// CEP:WHAT: The memory limit address fill.
// CEP:WHY: The limit register granularity leaves the low 20 bits implied; the fill makes the window's inclusive limit exact (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: PCI type-1 memory window layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: test_bridge_windows_decode_granularity_and_triplet.
pub const BRIDGE_MEM_LIMIT_FILL: u32 = 0xF_FFFF;

/// Address nibble mask of the I/O base/limit bytes (bits 7:4 carry address bits 15:12).
// CEP:WHAT: The I/O window byte mask.
// CEP:WHY: The low nibble is the capability code, not address; masking it is what gives the I/O window its 4 KB granularity (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition consumed by decode_io_window.
// CEP:ASSUMES: PCI type-1 I/O window layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: test_bridge_windows_decode_granularity_and_triplet.
pub const BRIDGE_IO_ADDR_NIBBLE_MASK: u8 = 0xF0;

/// Capability code in the low nibble that marks 32-bit I/O decoding (the upper registers are meaningful only with it).
// CEP:WHAT: The 32-bit I/O capability code.
// CEP:WHY: The bridge spec distinguishes 32-bit I/O decoding by this code; the decode requires it so the upper registers are never trusted from a bridge that does not implement the decode (TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: decode_io_window returns a closed window when either nibble differs from this code.
// CEP:ASSUMES: PCI type-1 I/O window layout; the model treats every other code as a closed window (16-bit-only forwarding policy belongs to the allocator, ticket CEP-130).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: test_bridge_windows_decode_granularity_and_triplet.
pub const BRIDGE_IO_CAP_NIBBLE: u8 = 0x01;

/// Right shift from the I/O address nibble into the 32-bit window (nibble at bits 15:12).
// CEP:WHAT: The I/O nibble-to-address shift.
// CEP:WHY: The shift places the nibble at address bits 15:12, giving the 4 KB granularity; one constant keeps base and limit arithmetic consistent (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: PCI type-1 I/O window layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: test_bridge_windows_decode_granularity_and_triplet.
pub const BRIDGE_IO_NIBBLE_SHIFT: u32 = 8;

/// Capability-nibble mask of the I/O base/limit bytes (the low nibble holds the 32-bit I/O capability code).
// CEP:WHAT: The I/O capability nibble mask.
// CEP:WHY: Separating the capability nibble from the address nibble keeps the decode's two masks independently named (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: PCI type-1 I/O window layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: test_bridge_windows_decode_granularity_and_triplet.
pub const BRIDGE_IO_CAP_NIBBLE_MASK: u8 = 0x0F;

/// Fill bits of the I/O window limit (the low 12 address bits decode as all ones).
// CEP:WHAT: The I/O limit address fill.
// CEP:WHY: The 4 KB granularity leaves the low 12 bits implied; the fill makes the window's inclusive limit exact (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: PCI type-1 I/O window layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: test_bridge_windows_decode_granularity_and_triplet.
pub const BRIDGE_IO_LIMIT_FILL: u32 = 0xFFF;

/// Bit width of one 16-bit window register (the upper I/O registers sit at address bits 31:16).
// CEP:WHAT: The 16-bit register width.
// CEP:WHY: The 32-bit I/O window shifts the upper register by this width; naming it keeps the combine single-sourced (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: test_bridge_windows_decode_granularity_and_triplet.
pub const BRIDGE_IO_UPPER_SHIFT: u32 = 16;

/// One bridge's forwarding window: an inclusive address range or closed.
///
/// A closed window is legal hardware (the bridge forwards nothing);
/// every validator treats a closed window as inert instead of an error,
/// and only an open window reaches the allocator (ticket CEP-130).
// CEP:WHAT: The decoded bridge address window structure.
// CEP:WHY: design.md 1.2 PCI bridge management decodes memory and I/O windows with their granularity limits before the allocator programs them; one closed/open record with exact inclusive bounds keeps both window kinds behind one validated shape (CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: none; data structure; the decodes are total producers.
// CEP:ASSUMES: Construction only through the decode functions, so the base/limit granularities hold by construction.
// CEP:COST: O(1) per method; Copy type, nine bytes of payload.
// CEP:EVIDENCE: test_bridge_windows_decode_granularity_and_triplet.
// CEP:SECURITY: Forged registers decode into exact bounded windows or the closed state, never an unbounded range (TM-1).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Window {
    open: bool,
    base: u32,
    limit: u32,
}

impl Window {
    /// A closed (disabled) window.
    // CEP:WHAT: Constructs the closed window.
    // CEP:WHY: The decodes need the inert state for disabled or unsupported windows; one constructor keeps the meaning explicit.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total constructor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: window decode tests in tests/pci_bridge_tests.rs.
    pub const fn closed() -> Self {
        Self {
            open: false,
            base: 0,
            limit: 0,
        }
    }

    /// True when the bridge forwards this window.
    // CEP:WHAT: Reports whether the window is open.
    // CEP:WHY: The allocator skips closed windows; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: window decode tests in tests/pci_bridge_tests.rs.
    pub const fn is_open(&self) -> bool {
        self.open
    }

    /// The inclusive window base.
    // CEP:WHAT: Returns the window base.
    // CEP:WHY: Window arithmetic reads the base; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Meaningful when open.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: window decode tests in tests/pci_bridge_tests.rs.
    pub const fn base(&self) -> u32 {
        self.base
    }

    /// The inclusive window limit.
    // CEP:WHAT: Returns the window limit.
    // CEP:WHY: Window arithmetic reads the limit; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Meaningful when open.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: window decode tests in tests/pci_bridge_tests.rs.
    pub const fn limit(&self) -> u32 {
        self.limit
    }
}

/// One collected bridge: its address, bus-number triple, and parent link.
///
/// The constructor validates the bus triple, so every `BridgeRecord`
/// satisfies primary < secondary <= subordinate by construction; the
/// tree validator checks the cross-record properties (containment,
/// overlap, cycles) over the collected list. The parent link is the
/// index of the bridge whose secondary bus this bridge sits on, or None
/// for a root bridge hanging off the scanned root bus.
// CEP:WHAT: The collected bridge record structure.
// CEP:WHY: design.md 1.2 PCI bridge management validates a collected bus tree, not one header; a private-field record with a validating constructor makes the triple rule an invariant while the parent index carries the topology the validator walks (CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: new returns BridgeWindowInvalid for a triple that violates primary < secondary <= subordinate; the tree validator adds the cross-record rejections.
// CEP:ASSUMES: Records are caller-collected from untrusted type-1 headers (TM-1); parent indices are caller-assigned and validated against the list by the tree validator.
// CEP:COST: O(1) construction and accessors; Copy type, eight bytes of payload.
// CEP:EVIDENCE: tree tests in tests/pci_bridge_tests.rs; proof_bridge_window_containment pins the triple rule.
// CEP:SECURITY: Forged triples fail closed at construction; forged parent links fail closed at validation (TM-1).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BridgeRecord {
    bdf: Bdf,
    primary: u8,
    secondary: u8,
    subordinate: u8,
    parent: Option<usize>,
}

impl BridgeRecord {
    /// Builds a bridge record, validating the bus-number triple.
    // CEP:WHAT: Constructs a validated bridge record from its raw triple.
    // CEP:WHY: The triple rule (primary < secondary <= subordinate) is the per-record half of the bus-window contract; enforcing it at the single construction path makes the invariant type-level (standards Law 6; design.md 1.2).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns BridgeWindowInvalid for a triple that violates the rule; total, never panics.
    // CEP:ASSUMES: The raw triple is untrusted device input (TM-1).
    // CEP:COST: O(1); two comparisons.
    // CEP:EVIDENCE: proof_bridge_window_containment; test_bridge_windows_decode_granularity_and_triplet.
    // CEP:SECURITY: Fail-closed triple gate (TM-1).
    pub const fn new(
        bdf: Bdf,
        primary: u8,
        secondary: u8,
        subordinate: u8,
    ) -> Result<Self, PciError> {
        match validate_bus_triple(primary, secondary, subordinate) {
            Ok(()) => Ok(Self {
                bdf,
                primary,
                secondary,
                subordinate,
                parent: None,
            }),
            Err(error) => Err(error),
        }
    }

    /// Attaches the parent link (the index of the upstream bridge).
    // CEP:WHAT: Sets the parent index of a record.
    // CEP:WHY: The collected list's topology is caller-assigned during collection; one mutator keeps the field private while the walk stays possible.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; the tree validator rejects out-of-bounds indices with BridgeWindowInvalid.
    // CEP:ASSUMES: The index refers to the same collected list; validation happens at tree time.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: tree tests in tests/pci_bridge_tests.rs.
    // CEP:SECURITY: The link is validated before it is walked (TM-1).
    pub fn set_parent(&mut self, parent: Option<usize>) {
        self.parent = parent;
    }

    /// The bridge's address.
    // CEP:WHAT: Returns the record's address.
    // CEP:WHY: Diagnostics and the registry key read it; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: tree tests in tests/pci_bridge_tests.rs.
    pub const fn bdf(&self) -> Bdf {
        self.bdf
    }

    /// The primary (upstream) bus number.
    // CEP:WHAT: Returns the primary bus number.
    // CEP:WHY: The containment check compares it against the parent window; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Validated by the constructor.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: tree tests in tests/pci_bridge_tests.rs.
    pub const fn primary(&self) -> u8 {
        self.primary
    }

    /// The secondary (downstream) bus number.
    // CEP:WHAT: Returns the secondary bus number.
    // CEP:WHY: The overlap and containment checks key on it; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Validated by the constructor.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: tree tests in tests/pci_bridge_tests.rs.
    pub const fn secondary(&self) -> u8 {
        self.secondary
    }

    /// The subordinate (highest downstream) bus number.
    // CEP:WHAT: Returns the subordinate bus number.
    // CEP:WHY: The overlap and containment checks key on it; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Validated by the constructor.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: tree tests in tests/pci_bridge_tests.rs.
    pub const fn subordinate(&self) -> u8 {
        self.subordinate
    }

    /// The parent link, when set.
    // CEP:WHAT: Returns the parent index.
    // CEP:WHY: The validator walks it; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: tree tests in tests/pci_bridge_tests.rs.
    pub const fn parent(&self) -> Option<usize> {
        self.parent
    }
}

/// Validates a bus-number triple: primary < secondary <= subordinate.
// CEP:WHAT: Decides the bridge bus-window triple rule.
// CEP:WHY: design.md 1.2 PCI bridge management states the rule; the pure total predicate is the single source the record constructor and the Kani harness pin (CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: Returns BridgeWindowInvalid for every triple that violates the rule; total over every triple, never panics.
// CEP:ASSUMES: The triple is untrusted device input (TM-1).
// CEP:COST: O(1); two comparisons.
// CEP:EVIDENCE: proof_bridge_window_containment; test_bridge_windows_decode_granularity_and_triplet.
// CEP:SECURITY: Fail-closed triple gate (TM-1).
pub const fn validate_bus_triple(
    primary: u8,
    secondary: u8,
    subordinate: u8,
) -> Result<(), PciError> {
    if primary >= secondary || secondary > subordinate {
        return Err(PciError::BridgeWindowInvalid);
    }
    Ok(())
}

/// Decodes the bridge memory window from its base and limit registers.
///
/// The registers carry address bits 31:20 in bits 15:4 (1 MB
/// granularity): base = (reg & mask) << 16, limit = (reg & mask) << 16 |
/// fill. A base decode above the limit decode means the window is
/// disabled and decodes closed.
// CEP:WHAT: Decodes the type-1 memory window with its granularity.
// CEP:WHY: design.md 1.2 PCI bridge management needs the memory window decoded before the allocator programs it; the pure total decode makes the granularity exact and the disabled state inert (CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: none; total over every register pair; a disabled window decodes closed instead of erroring.
// CEP:ASSUMES: The register pair is untrusted device input (TM-1); the window is the 32-bit memory space.
// CEP:COST: O(1); two masks, two shifts, one or, one comparison.
// CEP:EVIDENCE: test_bridge_windows_decode_granularity_and_triplet.
// CEP:SECURITY: Forged registers decode to an exact bounded window or the closed state (TM-1).
pub const fn decode_memory_window(base_reg: u16, limit_reg: u16) -> Window {
    let base = ((base_reg & BRIDGE_MEM_REG_MASK) as u32) << BRIDGE_MEM_REG_SHIFT;
    let limit = (((limit_reg & BRIDGE_MEM_REG_MASK) as u32) << BRIDGE_MEM_REG_SHIFT)
        | BRIDGE_MEM_LIMIT_FILL;
    Window {
        open: base <= limit,
        base,
        limit,
    }
}

/// Decodes the bridge I/O window from its four registers.
///
/// The 8-bit base and limit bytes carry the 32-bit I/O capability code
/// in their low nibbles and address bits 15:12 in their high nibbles;
/// the 16-bit upper registers carry address bits 31:16 (4 KB
/// granularity). Either capability nibble differing from the 32-bit
/// code decodes the window closed (the upper registers would be
/// untrustworthy), and a base above the limit decodes closed.
// CEP:WHAT: Decodes the type-1 I/O window with its capability and granularity.
// CEP:WHY: design.md 1.2 PCI bridge management needs the I/O window decoded exactly; the total decode keeps the capability check and the 4 KB granularity in one place so a forged register set cannot widen the window (CIV-REQ-009; TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: none; total over every register quadruple; unsupported or disabled windows decode closed instead of erroring.
// CEP:ASSUMES: The register quadruple is untrusted device input (TM-1); the model folds the 16-bit-only forwarding policy into the closed state (the allocator policy is ticket CEP-130).
// CEP:COST: O(1); four masks, two shifts, two ors, one comparison.
// CEP:EVIDENCE: test_bridge_windows_decode_granularity_and_triplet.
// CEP:SECURITY: A bridge without the 32-bit capability code never has its upper registers trusted (TM-1).
pub const fn decode_io_window(
    base_reg: u8,
    limit_reg: u8,
    base_upper: u16,
    limit_upper: u16,
) -> Window {
    if base_reg & BRIDGE_IO_CAP_NIBBLE_MASK != BRIDGE_IO_CAP_NIBBLE
        || limit_reg & BRIDGE_IO_CAP_NIBBLE_MASK != BRIDGE_IO_CAP_NIBBLE
    {
        return Window::closed();
    }
    let base = ((base_upper as u32) << BRIDGE_IO_UPPER_SHIFT)
        | (((base_reg & BRIDGE_IO_ADDR_NIBBLE_MASK) as u32) << BRIDGE_IO_NIBBLE_SHIFT);
    let limit = ((limit_upper as u32) << BRIDGE_IO_UPPER_SHIFT)
        | (((limit_reg & BRIDGE_IO_ADDR_NIBBLE_MASK) as u32) << BRIDGE_IO_NIBBLE_SHIFT)
        | BRIDGE_IO_LIMIT_FILL;
    Window {
        open: base <= limit,
        base,
        limit,
    }
}

/// Validates a collected bridge list as a bus tree.
///
/// Checks, in order: every parent index is inside the list
/// (`BridgeWindowInvalid` otherwise); every parent chain reaches a root
/// within list-length steps (`BridgeCycleDetected`); every child's
/// primary bus lies inside its parent's [secondary, subordinate]
/// window and its subordinate stays at or below the parent's
/// subordinate (`BridgeWindowInvalid`); and no two bridges outside an
/// ancestor-descendant relationship have overlapping
/// [secondary, subordinate] windows (`BridgeOverlap` — an ancestor's
/// window properly contains its descendants', so their overlap is the
/// legal shape). All walks are iterative with explicit step bounds, so
/// a cyclic list cannot hang or stack-overflow the validator.
// CEP:ID: CS-d85
// CEP:WHAT: Validates parent bounds, acyclicity, containment, and unrelated-window disjointness over the collected bridge list.
// CEP:WHY: design.md 1.2 PCI bridge management and bus enumeration require the bus tree's secondary windows to be disjoint outside ancestor chains, contained in their parents, and acyclic before the allocator programs bus numbers (ticket CEP-130); the collected records are untrusted (TM-1), so the tree must be validated, not assumed (CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: Returns BridgeWindowInvalid, BridgeCycleDetected, or BridgeOverlap per the violated property; total over every collected list, never panics, mutates nothing.
// CEP:ASSUMES: Parent indices refer to this list; the cycle bound is the list length (a chain visiting more records than the list holds must revisit one, so the bounded walk detects every cycle); the per-record triple rule already holds by the record constructor.
// CEP:COST: O(n^2) worst case (pairwise overlap with bounded ancestry walks), n the list length; no allocation, no recursion.
// CEP:EVIDENCE: test_bridge_tree_rejects_overlap_containment_and_cycle.
// CEP:SECURITY: Forged topologies (overlaps, containment violations, cycles, dangling parents) are rejected with typed errors; a cycle cannot hang the walk (TM-1).
pub fn validate_bridge_tree(records: &[BridgeRecord]) -> Result<(), PciError> {
    for record in records {
        if let Some(parent) = record.parent() {
            if parent >= records.len() {
                return Err(PciError::BridgeWindowInvalid);
            }
        }
    }
    for record in records {
        let mut current = record.parent();
        let mut steps = 0;
        while let Some(parent_index) = current {
            steps += 1;
            if steps > records.len() {
                return Err(PciError::BridgeCycleDetected);
            }
            current = records[parent_index].parent();
        }
    }
    for record in records {
        if let Some(parent) = record.parent() {
            let upstream = records[parent];
            if record.primary() < upstream.secondary()
                || record.primary() > upstream.subordinate()
                || record.subordinate() > upstream.subordinate()
            {
                return Err(PciError::BridgeWindowInvalid);
            }
        }
    }
    let mut index = 0;
    while index < records.len() {
        let mut other = index + 1;
        while other < records.len() {
            let first = records[index];
            let second = records[other];
            let overlapping = first.secondary() <= second.subordinate()
                && second.secondary() <= first.subordinate();
            if overlapping
                && !is_ancestor(records, index, other)
                && !is_ancestor(records, other, index)
            {
                return Err(PciError::BridgeOverlap);
            }
            other += 1;
        }
        index += 1;
    }
    Ok(())
}

/// Decides whether one record is an ancestor of another through parent links.
// CEP:WHAT: Walks the parent chain to test ancestry.
// CEP:WHY: The overlap rule exempts ancestor-descendant pairs (a parent's window contains its child's by design, design.md 1.2 PCI bridge management), so the pairwise check needs the relation; the bounded walk keeps the helper total (cycles were already rejected, and the bound is defense in depth).
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate returning false when the chain does not reach the candidate within the bound.
// CEP:ASSUMES: Both indices are inside the list (enforced by the caller); cycles are rejected before this runs.
// CEP:COST: O(list length) worst case per call.
// CEP:EVIDENCE: test_bridge_tree_rejects_overlap_containment_and_cycle.
fn is_ancestor(records: &[BridgeRecord], ancestor: usize, descendant: usize) -> bool {
    let mut current = records[descendant].parent();
    let mut steps = 0;
    while let Some(parent_index) = current {
        if parent_index == ancestor {
            return true;
        }
        steps += 1;
        if steps > records.len() {
            return false;
        }
        current = records[parent_index].parent();
    }
    false
}
