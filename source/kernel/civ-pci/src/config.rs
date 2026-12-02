// CEP:FILE: source/kernel/civ-pci/src/config.rs
// CEP:WHAT: Config-space addressing and identity decode: the bus/device/function address type with its ranges, register-offset validation for 16- and 32-bit reads, the config read trait the hardware port will implement (ticket CEP-129), presence classification, vendor/device/class/revision/header-type decode, and the single-function scan that classifies one bus/device/function triple.
// CEP:WHY: design.md 1.2 makes the PCI configuration interface and PCI enumeration platform components and design.md 5.3 requires typed register access with device input treated as untrusted; one validated address type plus one typed read layer keeps every later decode (BAR, bridge, MSI-X) fed by addresses and values that passed the same fail-closed gate (CIV-REQ-009; threat model TM-1).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Bdf::new rejects device > 31 with BadDevice and function > 7 with BadFunction; offset validators reject misaligned and out-of-range offsets with BadOffset; the typed read layer propagates those rejections before any backend call; scan_function returns VendorAbsent for the 0xFFFF vendor and never panics.
// CEP:ASSUMES: Config space is 256 bytes per function (the PCI Local Bus spec); the backend behind PciConfig is trusted to be memory-safe but every value it returns is untrusted device input (TM-1); the model performs no writes and no port I/O (the real CF8/CFC or ECAM port is ticket CEP-129); bus numbers use the whole u8 range.
// CEP:COST: O(1) per validation and decode; scan_function is four backend reads plus O(1) classification; no allocation, no state.
// CEP:EVIDENCE: addressing, offset, presence, and scan tests in source/kernel/civ-pci/tests/pci_tests.rs; Kani harnesses proof_presence_classification_total in src/proofs.rs.
// CEP:SECURITY: Threat model TM-1 (malicious or buggy device input): forged vendor ids, header types, and class codes are classified by total pure functions and rejected through typed errors; the 0xFFFF vendor is classified absent instead of trusted (design.md 5.3 device input untrusted).

//! Config-space addressing, identity decode, and the read trait.

use crate::error::PciError;

/// Highest legal device number on one PCI bus (device 0..=31).
// CEP:WHAT: The inclusive device-number bound of a PCI bus.
// CEP:WHY: The PCI Local Bus spec encodes the device in bits 7:3 of the address, so the range is a hardware constant that Bdf::new enforces fail-closed (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: Bdf::new returns BadDevice above this bound.
// CEP:ASSUMES: Legacy PCI 5-bit device encoding; PCI Express extended segments are the port's concern (ticket CEP-129).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: test_bdf_and_offset_validation_rejects_out_of_range.
pub const MAX_DEVICE: u8 = 31;

/// Highest legal function number of one PCI device (function 0..=7).
// CEP:WHAT: The inclusive function-number bound of a PCI device.
// CEP:WHY: The PCI Local Bus spec encodes the function in bits 2:0, so the range is a hardware constant that Bdf::new enforces fail-closed (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: Bdf::new returns BadFunction above this bound.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: test_bdf_and_offset_validation_rejects_out_of_range.
pub const MAX_FUNCTION: u8 = 7;

/// Vendor-id value that classifies a function as absent.
// CEP:WHAT: The all-ones vendor id that marks an absent function.
// CEP:WHY: Config-space reads of absent functions return all ones on real hardware; classifying exactly this value as absent (and every other value as present) is the presence contract the scan and the Kani harness pin (design.md 1.2 bus enumeration).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition consumed by classify_presence.
// CEP:ASSUMES: The backend returns all ones for absent functions on real hardware; a forged 0xFFFF from a present device is classified absent, which fails closed (TM-1).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_presence_classification_total; test_presence_classification_exact_boundary.
pub const ABSENT_VENDOR_ID: u16 = 0xFFFF;

/// Register offset of the vendor id (16-bit).
// CEP:WHAT: The vendor-id register offset.
// CEP:WHY: Named offsets keep every read site addressing the same register (standards Law 7) and let offset validation stay generic.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: PCI type-0/type-1 header layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: scan tests in tests/pci_tests.rs.
pub const VENDOR_ID_OFFSET: u8 = 0x00;

/// Register offset of the device id (16-bit).
// CEP:WHAT: The device-id register offset.
// CEP:WHY: Named offsets keep driver-matching identity reads single-sourced (standards Law 7; design.md 5.1 device identity).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: PCI header layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: scan tests in tests/pci_tests.rs.
pub const DEVICE_ID_OFFSET: u8 = 0x02;

/// Register offset of the class-code and revision dword (32-bit).
// CEP:WHAT: The class-code/revision register offset.
// CEP:WHY: The class triple plus revision live in one dword at this offset; naming it keeps the decode and its byte order single-sourced (design.md 5.1 device identity; standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: PCI header layout: byte zero is revision, byte one the programming interface, byte two the subclass, byte three the base class.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: class decode assertions in tests/pci_tests.rs.
pub const CLASS_REVISION_OFFSET: u8 = 0x08;

/// Register offset of the header-type byte (inside the 16-bit read at 0x0E).
// CEP:WHAT: The header-type register offset.
// CEP:WHY: Header dispatch between type-0 devices and type-1 bridges (design.md 1.2 PCI bridge management) starts at this named register.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: PCI header layout; the byte at this offset is the type, bit seven is the multi-function flag.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: header dispatch tests in tests/pci_tests.rs.
pub const HEADER_TYPE_OFFSET: u8 = 0x0E;

/// Register offset of the capabilities pointer (32-bit read).
// CEP:WHAT: The capabilities-pointer register offset.
// CEP:WHY: The MSI-X capability walk (crate::msix) starts at this named register; one constant keeps the walk and the docs addressing the same dword (design.md 1.2 PCIe capability discovery; standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: PCI capabilities-pointer register; bit 31 of the dword read is the terminator flag in this model (see crate::msix).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: capability walk tests in tests/pci_msix_tests.rs.
pub const CAP_PTR_OFFSET: u8 = 0x34;

/// Highest legal byte offset for a 16-bit register read (0x00..=0xFE, even).
// CEP:WHAT: The inclusive 16-bit read offset bound.
// CEP:WHY: A 16-bit read at offset o touches o and o+1, so the last legal even offset is the last-but-one byte of the 256-byte space; naming the bound keeps validation and documentation one constant (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: validate_word_offset rejects offsets above this bound with BadOffset.
// CEP:ASSUMES: 256-byte config space.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: test_bdf_and_offset_validation_rejects_out_of_range.
pub const WORD_OFFSET_MAX: u8 = 0xFE;

/// Highest legal byte offset for a 32-bit register read (0x00..=0xFC, dword-aligned).
// CEP:WHAT: The inclusive 32-bit read offset bound.
// CEP:WHY: A 32-bit read at offset o touches o..o+3, so the last legal aligned offset is the last dword of the 256-byte space; naming the bound keeps validation single-sourced (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: validate_dword_offset rejects offsets above this bound with BadOffset.
// CEP:ASSUMES: 256-byte config space.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: test_bdf_and_offset_validation_rejects_out_of_range.
pub const DWORD_OFFSET_MAX: u8 = 0xFC;

/// Required alignment of 16-bit read offsets.
// CEP:WHAT: The 16-bit read alignment step.
// CEP:WHY: PCI registers are 16-bit aligned; the validator needs the named step so misaligned forged offsets fail closed (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: validate_word_offset rejects offsets not divisible by this step with BadOffset.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: test_bdf_and_offset_validation_rejects_out_of_range.
pub const WORD_OFFSET_STEP: u8 = 0x02;

/// Required alignment of 32-bit read offsets.
// CEP:WHAT: The 32-bit read alignment step.
// CEP:WHY: PCI registers are dword aligned; the validator needs the named step so misaligned forged offsets (and forged capability pointers) fail closed (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: validate_dword_offset rejects offsets not divisible by this step with BadOffset.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: test_bdf_and_offset_validation_rejects_out_of_range; capability-walk tests.
pub const DWORD_OFFSET_STEP: u8 = 0x04;

/// Multi-function flag bit of the header-type byte.
// CEP:WHAT: The header-type multi-function bit mask.
// CEP:WHY: The scan rule "probe functions one to seven only when function zero sets this bit" (design.md 1.2 bus enumeration) needs the named bit so the classification is single-sourced.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition consumed by is_multi_function.
// CEP:ASSUMES: PCI header layout (bit seven).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: scan tests in tests/pci_tests.rs.
pub const HEADER_TYPE_MULTI_FN_BIT: u8 = 0x80;

/// Mask of the header-type layout code (bits 6:0 of the header-type byte).
// CEP:WHAT: The header-type layout mask.
// CEP:WHY: The layout code is the low seven bits so the multi-function flag never leaks into the dispatch; naming the mask keeps decode and docs consistent (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition consumed by decode_header_type.
// CEP:ASSUMES: PCI header layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: header dispatch tests in tests/pci_tests.rs.
pub const HEADER_TYPE_CODE_MASK: u8 = 0x7F;

/// Header-type layout code of a type-0 endpoint (normal device).
// CEP:WHAT: The type-0 layout code.
// CEP:WHY: decode_header_type dispatches this code to HeaderType::Device, which selects the six-BAR decode (design.md 1.2 PCI enumeration).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: PCI header layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: header dispatch tests in tests/pci_tests.rs.
pub const HEADER_TYPE_DEVICE_CODE: u8 = 0x00;

/// Header-type layout code of a type-1 PCI-to-PCI bridge.
// CEP:WHAT: The type-1 layout code.
// CEP:WHY: decode_header_type dispatches this code to HeaderType::Bridge, which selects the two-BAR decode and the bridge bus-window validation (design.md 1.2 PCI bridge management).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: PCI header layout.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: bridge tests in tests/pci_tests.rs.
pub const HEADER_TYPE_BRIDGE_CODE: u8 = 0x01;

/// Low-byte mask of a 16-bit register read (the header-type byte lives in the low half of the 0x0E word).
// CEP:WHAT: The low-byte mask for 16-bit reads.
// CEP:WHY: Reading the header-type byte through a 16-bit read needs the named mask so the byte extraction is single-sourced (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Little-endian register packing, matching the hardware port contract (ticket CEP-129).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: scan tests in tests/pci_tests.rs.
pub const WORD_LOW_BYTE_MASK: u16 = 0x00FF;

/// A bus/device/function config-space address.
///
/// The address is the enumeration key: the registry stores and
/// deduplicates by it, and every config read carries it. The constructor
/// is the only way to build one, so the PCI ranges (device 0..=31,
/// function 0..=7) are an invariant of the type, enforced fail-closed
/// with `PciError::BadDevice` and `PciError::BadFunction`.
// CEP:WHAT: The validated bus/device/function address structure.
// CEP:WHY: design.md 1.2 bus enumeration and 5.1 device identity need one address type whose ranges cannot be bypassed; a private-field struct built by a validating constructor makes out-of-range addressing unrepresentable at every later decode site (CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: new returns BadDevice for device > MAX_DEVICE and BadFunction for function > MAX_FUNCTION; no panic path.
// CEP:ASSUMES: Bus numbers span the full u8 range (segment handling belongs to the port, ticket CEP-129).
// CEP:COST: O(1); Copy type, one three-byte payload, no drop glue.
// CEP:EVIDENCE: test_bdf_and_offset_validation_rejects_out_of_range; Kani harness proof_registry_bdf_unique.
// CEP:SECURITY: Forged addresses fail closed at construction (TM-2 malicious caller).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Default)]
pub struct Bdf {
    bus: u8,
    device: u8,
    function: u8,
}

impl Bdf {
    /// Builds an address from raw parts, enforcing the PCI ranges.
    // CEP:WHAT: Constructs a validated bus/device/function address.
    // CEP:WHY: The constructor is the single fail-closed gate for the address ranges; every Bdf in the system passes it, so later decodes never re-check the ranges (standards Law 6).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns BadDevice above MAX_DEVICE and BadFunction above MAX_FUNCTION; total over the raw input domain, never panics.
    // CEP:ASSUMES: Raw caller-supplied parts are untrusted (TM-2).
    // CEP:COST: O(1); two comparisons.
    // CEP:EVIDENCE: test_bdf_and_offset_validation_rejects_out_of_range; proof_registry_bdf_unique.
    // CEP:SECURITY: Out-of-range parts are rejected, not clamped (TM-2).
    pub const fn new(bus: u8, device: u8, function: u8) -> Result<Self, PciError> {
        if device > MAX_DEVICE {
            return Err(PciError::BadDevice);
        }
        if function > MAX_FUNCTION {
            return Err(PciError::BadFunction);
        }
        Ok(Self {
            bus,
            device,
            function,
        })
    }

    /// The bus number.
    // CEP:WHAT: Returns the bus number.
    // CEP:WHY: Registry keys and diagnostics need the raw component; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: scan tests in tests/pci_tests.rs and registry tests in tests/pci_registry_tests.rs.
    pub const fn bus(self) -> u8 {
        self.bus
    }

    /// The device number (0..=31 by construction).
    // CEP:WHAT: Returns the device number.
    // CEP:WHY: Registry keys and diagnostics need the raw component; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The constructor validated the range.
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: scan tests in tests/pci_tests.rs and registry tests in tests/pci_registry_tests.rs.
    pub const fn device(self) -> u8 {
        self.device
    }

    /// The function number (0..=7 by construction).
    // CEP:WHAT: Returns the function number.
    // CEP:WHY: Registry keys and diagnostics need the raw component; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The constructor validated the range.
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: scan tests in tests/pci_tests.rs and registry tests in tests/pci_registry_tests.rs.
    pub const fn function(self) -> u8 {
        self.function
    }
}

/// The decoded header layout of a function.
///
/// Type 0 selects the endpoint decode path (six BARs); type 1 selects
/// the bridge decode path (two BARs plus bus windows). Every other
/// layout code (including the type-2 CardBus layout) classifies as
/// `Reserved` and fails closed at the later decode steps rather than
/// being silently treated as a device or a bridge.
// CEP:WHAT: The header-type dispatch classification.
// CEP:WHY: design.md 1.2 PCI bridge management and PCI enumeration require the type-0/type-1 split; a total three-arm classification with an explicit Reserved arm keeps unknown layouts from being mis-decoded as endpoints (CIV-REQ-009; TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: none; the classification is total and never panics; Reserved carries the raw code for diagnostics.
// CEP:ASSUMES: Layout codes are the low seven bits of the header-type byte.
// CEP:COST: O(1); two comparisons worst case.
// CEP:EVIDENCE: header dispatch tests in tests/pci_tests.rs.
// CEP:SECURITY: Forged layout codes land in Reserved instead of a default device arm (TM-1).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum HeaderType {
    /// Type-0 endpoint layout (six BAR slots at 0x10..=0x27).
    Device,
    /// Type-1 PCI-to-PCI bridge layout (two BAR slots, bus windows).
    Bridge,
    /// Any other layout code, carried raw; later decodes fail closed.
    Reserved(u8),
}

/// Whether a config-space function is present, from its vendor id.
// CEP:WHAT: The presence classification.
// CEP:WHY: design.md 1.2 bus enumeration treats the 0xFFFF vendor as absent; the explicit two-arm type keeps the scan from registering forged all-ones read-backs (TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: none; total classification.
// CEP:ASSUMES: none.
// CEP:COST: O(1); Copy type with no state.
// CEP:EVIDENCE: proof_presence_classification_total; test_presence_classification_exact_boundary.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Presence {
    /// The vendor id differs from the absent value.
    Present,
    /// The vendor id is exactly 0xFFFF.
    Absent,
}

/// The class-code triple plus revision of a function.
///
/// Decoded from the 32-bit register at `CLASS_REVISION_OFFSET`:
/// byte zero is the revision id, byte one the programming interface,
/// byte two the subclass, byte three the base class. The triple is the
/// driver-matching identity of the second tier (vendor plus class,
/// crate::registry).
// CEP:WHAT: The class-code and revision identity structure.
// CEP:WHY: design.md 5.1 device identity and driver matching need the decoded class triple; one pure decode keeps the byte order single-sourced so the match tier cannot mis-order bytes (CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: none; the decode is total over every u32.
// CEP:ASSUMES: Register packing is little-endian per the port contract (ticket CEP-129).
// CEP:COST: O(1); four byte extractions.
// CEP:EVIDENCE: class decode assertions in tests/pci_tests.rs.
// CEP:SECURITY: Forged class codes are stored as decoded and matched exactly; no code is executed from them (TM-1).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Default)]
pub struct ClassCode {
    class: u8,
    subclass: u8,
    prog_if: u8,
    revision: u8,
}

impl ClassCode {
    /// Builds a class identity from raw parts (tests and proofs).
    // CEP:WHAT: Constructs a class identity from raw components.
    // CEP:WHY: The scan path decodes from the register dword; the raw-parts constructor gives tests and proofs the same type without synthesizing dwords.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over all component values.
    // CEP:ASSUMES: Parts are caller data; every value is legal.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: registry tests in tests/pci_registry_tests.rs.
    pub const fn from_parts(class: u8, subclass: u8, prog_if: u8, revision: u8) -> Self {
        Self {
            class,
            subclass,
            prog_if,
            revision,
        }
    }

    /// The base class code.
    // CEP:WHAT: Returns the base class code.
    // CEP:WHY: Driver matching compares the base class; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: class decode assertions in tests/pci_tests.rs and driver matching tests in tests/pci_registry_tests.rs.
    pub const fn class(self) -> u8 {
        self.class
    }

    /// The subclass code.
    // CEP:WHAT: Returns the subclass code.
    // CEP:WHY: Driver matching compares the subclass; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: class decode assertions in tests/pci_tests.rs and driver matching tests in tests/pci_registry_tests.rs.
    pub const fn subclass(self) -> u8 {
        self.subclass
    }

    /// The programming-interface byte.
    // CEP:WHAT: Returns the programming-interface byte.
    // CEP:WHY: The prog-if byte distinguishes variants within one class; diagnostics and later matching tiers read it through one accessor.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: class decode assertions in tests/pci_tests.rs.
    pub const fn prog_if(self) -> u8 {
        self.prog_if
    }

    /// The revision id.
    // CEP:WHAT: Returns the revision id.
    // CEP:WHY: The revision completes the device identity record (design.md 5.1); one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: class decode assertions in tests/pci_tests.rs.
    pub const fn revision(self) -> u8 {
        self.revision
    }
}

/// The caller-implemented config-space read seam.
///
/// The model performs no port I/O and no MMIO: the hardware port (ECAM
/// window or CF8/CFC port I/O, design.md 1.2 PCI configuration
/// interface) is ticket CEP-129 and will implement this trait over real
/// hardware. Reads take an already-validated address and a
/// model-validated offset, and return a raw value; every returned value
/// is untrusted device input (threat model TM-1) and is decoded by the
/// total classifiers of this crate, never trusted.
// CEP:WHAT: The config-space read trait implemented by the hardware port.
// CEP:WHY: design.md 5.3 requires typed register access and the crate boundary must hold no hardware; a two-method trait with static dispatch keeps the model host-testable and proof-friendly while the real port lands behind ticket CEP-129 (standards Law 6).
// CEP:STATUS: complete
// CEP:FAILURE: Implementations return raw values and cannot fail through this seam; unreachable or erroring backends are the port's typed layer (CEP-129), not the model's.
// CEP:ASSUMES: The implementation is memory-safe; offsets arriving here were validated by read_word/read_dword; returned values are untrusted (TM-1).
// CEP:COST: One indirect or inlined read per call; no allocation in the model.
// CEP:EVIDENCE: FakeConfig-backed tests in tests/pci_tests.rs.
// CEP:SECURITY: The seam is read-only; the model never writes config space, so a compromised backend cannot be driven to mutate device state through this crate (TM-1; design.md 5.3).
pub trait PciConfig {
    /// Reads the 16-bit register at the validated offset.
    // CEP:WHAT: The 16-bit read method of the port seam.
    // CEP:WHY: Vendor, device, header-type, and capability-message-control reads share one 16-bit method so the port implements exactly one path per width.
    // CEP:STATUS: complete
    // CEP:FAILURE: Implementation-defined; the model treats the returned value as untrusted input.
    // CEP:ASSUMES: The offset is even and at most WORD_OFFSET_MAX when called through read_word.
    // CEP:COST: One read.
    // CEP:EVIDENCE: tests/pci_tests.rs through the FakeConfig backend.
    // CEP:SECURITY: Returned value is untrusted (TM-1).
    fn read_u16(&self, bdf: Bdf, offset: u8) -> u16;

    /// Reads the 32-bit register at the validated offset.
    // CEP:WHAT: The 32-bit read method of the port seam.
    // CEP:WHY: Class-code, BAR, capability-pointer, and MSI-X table-offset reads share one 32-bit method.
    // CEP:STATUS: complete
    // CEP:FAILURE: Implementation-defined; the model treats the returned value as untrusted input.
    // CEP:ASSUMES: The offset is dword-aligned and at most DWORD_OFFSET_MAX when called through read_dword.
    // CEP:COST: One read.
    // CEP:EVIDENCE: tests/pci_tests.rs through the FakeConfig backend.
    // CEP:SECURITY: Returned value is untrusted (TM-1).
    fn read_u32(&self, bdf: Bdf, offset: u8) -> u32;
}

/// The identity one scan of a single function collects.
///
/// The record carries everything the registry stores before BAR probing:
/// address, vendor/device ids, class identity, header layout, and the
/// multi-function flag of the function-zero header (the caller's
/// function-loop policy: probe functions one to seven only when
/// function zero sets the flag).
// CEP:WHAT: The single-function scan result structure.
// CEP:WHY: design.md 1.2 PCI enumeration and 5.1 device identity need one collected identity record per function that the registry consumes; isolating it from the registry keeps the scan pure over the read seam (CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: none; the structure is data; scan_function is the fallible producer.
// CEP:ASSUMES: The values came through the read seam and are untrusted but already classified (TM-1).
// CEP:COST: Copy type, sixteen bytes of payload.
// CEP:EVIDENCE: scan tests in tests/pci_tests.rs.
// CEP:SECURITY: Stores decoded identity only; no raw dword is retained (TM-1).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FunctionInfo {
    bdf: Bdf,
    vendor: u16,
    device: u16,
    class: ClassCode,
    header: HeaderType,
    multi_function: bool,
}

impl FunctionInfo {
    /// The function's address.
    // CEP:WHAT: Returns the scanned function's address.
    // CEP:WHY: The registry keys on the address; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: scan tests in tests/pci_tests.rs.
    pub const fn bdf(&self) -> Bdf {
        self.bdf
    }

    /// The vendor id.
    // CEP:WHAT: Returns the scanned vendor id.
    // CEP:WHY: Driver matching's first tier compares it; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: scan assertions in tests/pci_tests.rs and driver-match input tests in tests/pci_registry_tests.rs.
    pub const fn vendor(&self) -> u16 {
        self.vendor
    }

    /// The device id.
    // CEP:WHAT: Returns the scanned device id.
    // CEP:WHY: Driver matching's exact tier compares it; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: scan assertions in tests/pci_tests.rs and driver-match input tests in tests/pci_registry_tests.rs.
    pub const fn device_id(&self) -> u16 {
        self.device
    }

    /// The class identity.
    // CEP:WHAT: Returns the scanned class identity.
    // CEP:WHY: Driver matching's second tier compares it; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: scan assertions in tests/pci_tests.rs and driver-match input tests in tests/pci_registry_tests.rs.
    pub const fn class_code(&self) -> ClassCode {
        self.class
    }

    /// The decoded header layout.
    // CEP:WHAT: Returns the scanned header layout.
    // CEP:WHY: The registry record and later BAR decode branch on it; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: scan tests in tests/pci_tests.rs.
    pub const fn header(&self) -> HeaderType {
        self.header
    }

    /// The function-zero multi-function flag (as read on this function).
    // CEP:WHAT: Returns the multi-function flag of the scanned header.
    // CEP:WHY: The caller's function-loop policy (probe one to seven only when function zero sets the bit) needs the flag surfaced next to the identity (design.md 1.2 bus enumeration).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The flag is meaningful on the function-zero header; the model surfaces it for every scanned function and documents the caller's policy.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: scan tests in tests/pci_tests.rs.
    pub const fn multi_function(&self) -> bool {
        self.multi_function
    }
}

/// Validates a 16-bit register offset: even and at most `WORD_OFFSET_MAX`.
// CEP:WHAT: Validates one 16-bit read offset.
// CEP:WHY: Untrusted offsets (forged capability pointers, arithmetic slips) must fail closed before the read seam is invoked (standards Law 6; TM-2).
// CEP:STATUS: complete
// CEP:FAILURE: Returns BadOffset for odd offsets and offsets above WORD_OFFSET_MAX; total, never panics.
// CEP:ASSUMES: 256-byte config space.
// CEP:COST: O(1); one modulo and one comparison.
// CEP:EVIDENCE: test_bdf_and_offset_validation_rejects_out_of_range.
// CEP:SECURITY: Fail-closed offset gate (TM-2).
pub const fn validate_word_offset(offset: u8) -> Result<(), PciError> {
    if !offset.is_multiple_of(WORD_OFFSET_STEP) || offset > WORD_OFFSET_MAX {
        return Err(PciError::BadOffset);
    }
    Ok(())
}

/// Validates a 32-bit register offset: dword-aligned and at most `DWORD_OFFSET_MAX`.
// CEP:WHAT: Validates one 32-bit read offset.
// CEP:WHY: Untrusted offsets must fail closed before the read seam is invoked; the capability walk and the BAR probe arithmetic route through this gate (standards Law 6; TM-2).
// CEP:STATUS: complete
// CEP:FAILURE: Returns BadOffset for non-aligned offsets and offsets above DWORD_OFFSET_MAX; total, never panics.
// CEP:ASSUMES: 256-byte config space.
// CEP:COST: O(1); one modulo and one comparison.
// CEP:EVIDENCE: test_bdf_and_offset_validation_rejects_out_of_range; capability-walk tests.
// CEP:SECURITY: Fail-closed offset gate (TM-2).
pub const fn validate_dword_offset(offset: u8) -> Result<(), PciError> {
    if !offset.is_multiple_of(DWORD_OFFSET_STEP) || offset > DWORD_OFFSET_MAX {
        return Err(PciError::BadOffset);
    }
    Ok(())
}

/// Classifies a vendor id: absent exactly when it is 0xFFFF.
// CEP:WHAT: Decides presence from a vendor id.
// CEP:WHY: design.md 1.2 bus enumeration defines the 0xFFFF rule; the pure total function is the single source the scan and the Kani harness pin (CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: none; total over every u16, never panics.
// CEP:ASSUMES: The vendor id is untrusted device input (TM-1); any value other than the exact absent value classifies present, and the later decodes treat its content as untrusted.
// CEP:COST: O(1); one comparison.
// CEP:EVIDENCE: proof_presence_classification_total; test_presence_classification_exact_boundary.
// CEP:SECURITY: A forged 0xFFFF is classified absent (fails closed by skipping the function); a forged other value classifies present and flows into the typed decoders (TM-1).
pub const fn classify_presence(vendor: u16) -> Presence {
    if vendor == ABSENT_VENDOR_ID {
        Presence::Absent
    } else {
        Presence::Present
    }
}

/// Decodes the header layout from the raw header-type byte.
// CEP:WHAT: Dispatches the header layout from the raw byte.
// CEP:WHY: design.md 1.2 PCI bridge management splits the type-0 and type-1 decode paths; the total classification keeps the multi-function bit out of the layout code and unknown layouts in Reserved (CIV-REQ-009; TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: none; total over every u8, never panics.
// CEP:ASSUMES: The raw byte is untrusted device input (TM-1).
// CEP:COST: O(1); mask plus two comparisons.
// CEP:EVIDENCE: header dispatch tests in tests/pci_tests.rs.
// CEP:SECURITY: Reserved carries the forged code for diagnostics instead of executing a default arm (TM-1).
pub const fn decode_header_type(raw: u8) -> HeaderType {
    let code = raw & HEADER_TYPE_CODE_MASK;
    if code == HEADER_TYPE_DEVICE_CODE {
        HeaderType::Device
    } else if code == HEADER_TYPE_BRIDGE_CODE {
        HeaderType::Bridge
    } else {
        HeaderType::Reserved(code)
    }
}

/// Reads the multi-function flag from the raw header-type byte.
// CEP:WHAT: Extracts the multi-function flag.
// CEP:WHY: The function-loop policy (probe functions one to seven only when function zero sets the bit) is driven by this single named bit (design.md 1.2 bus enumeration).
// CEP:STATUS: complete
// CEP:FAILURE: none; total over every u8.
// CEP:ASSUMES: The raw byte is untrusted device input (TM-1); a forged bit only widens the caller's probe set, and every probed function still passes the presence gate.
// CEP:COST: O(1); one mask and comparison.
// CEP:EVIDENCE: scan tests in tests/pci_tests.rs.
pub const fn is_multi_function(raw: u8) -> bool {
    raw & HEADER_TYPE_MULTI_FN_BIT != 0
}

/// Decodes the class identity from the 32-bit register at `CLASS_REVISION_OFFSET`.
// CEP:WHAT: Splits the class/revision dword into its four bytes.
// CEP:WHY: design.md 5.1 device identity needs the class triple for the second driver-matching tier; the pure byte split keeps the register order single-sourced so the match tier cannot mis-order bytes (CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: none; total over every u32.
// CEP:ASSUMES: Little-endian register packing (revision in byte zero) per the port contract (ticket CEP-129); the dword is untrusted (TM-1).
// CEP:COST: O(1); four shifts and masks.
// CEP:EVIDENCE: class decode assertions in tests/pci_tests.rs.
// CEP:SECURITY: Forged class codes are stored decoded and compared exactly; nothing executes from them (TM-1).
pub const fn decode_class(raw: u32) -> ClassCode {
    ClassCode::from_parts(
        (raw >> 24) as u8,
        (raw >> 16) as u8,
        (raw >> 8) as u8,
        raw as u8,
    )
}

/// Reads one 16-bit register through the seam after validating the offset.
// CEP:WHAT: The typed 16-bit read over the port seam.
// CEP:WHY: design.md 5.3 requires typed register access; routing every 16-bit read through one validating wrapper means no caller can bypass the offset gate (standards Law 6).
// CEP:STATUS: complete
// CEP:FAILURE: Returns BadOffset for invalid offsets before any backend call; the backend read itself cannot fail through this seam.
// CEP:ASSUMES: The backend is memory-safe; the returned value is untrusted (TM-1).
// CEP:COST: O(1); one validation plus one read.
// CEP:EVIDENCE: offset validation tests in tests/pci_tests.rs.
// CEP:SECURITY: The offset gate keeps forged offsets away from the port (TM-2).
pub fn read_word<C: PciConfig>(cfg: &C, bdf: Bdf, offset: u8) -> Result<u16, PciError> {
    validate_word_offset(offset)?;
    Ok(cfg.read_u16(bdf, offset))
}

/// Reads one 32-bit register through the seam after validating the offset.
// CEP:WHAT: The typed 32-bit read over the port seam.
// CEP:WHY: design.md 5.3 requires typed register access; routing every 32-bit read through one validating wrapper means the capability walk, BAR probe, and class read share one gate (standards Law 6).
// CEP:STATUS: complete
// CEP:FAILURE: Returns BadOffset for invalid offsets before any backend call; the backend read itself cannot fail through this seam.
// CEP:ASSUMES: The backend is memory-safe; the returned value is untrusted (TM-1).
// CEP:COST: O(1); one validation plus one read.
// CEP:EVIDENCE: offset validation tests in tests/pci_tests.rs.
// CEP:SECURITY: The offset gate keeps forged offsets away from the port (TM-2).
pub fn read_dword<C: PciConfig>(cfg: &C, bdf: Bdf, offset: u8) -> Result<u32, PciError> {
    validate_dword_offset(offset)?;
    Ok(cfg.read_u32(bdf, offset))
}

/// Scans one function: presence, identity, class, and header layout.
///
/// The scan is the enumeration atom (design.md 1.2 PCI enumeration):
/// read the vendor id and classify presence (0xFFFF fails closed with
/// `VendorAbsent`), then read the device id, the class/revision dword,
/// and the header-type byte, and return the collected identity. BAR
/// probing is deliberately not part of the scan: sizing writes all-ones
/// into the BAR, which is port I/O the model does not perform (the
/// caller supplies size read-backs to the BAR decoder; tickets
/// CEP-129/CEP-130).
// CEP:ID: CS-d81
// CEP:WHAT: Collects the identity of one function through the validated read seam.
// CEP:WHY: design.md 1.2 PCI enumeration and 5.1 device identity need one fail-closed scan atom that the bus walk and the registry consume; every value it reads is untrusted device input classified by total decoders (CIV-REQ-009; TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: Returns VendorAbsent when the vendor id classifies absent; propagates BadOffset only if a named register offset were invalid (unreachable with the shipped constants); never panics.
// CEP:ASSUMES: The backend behind the seam is memory-safe and returns untrusted values (TM-1); the function-zero multi-function flag is surfaced for every function and the caller applies the probe policy.
// CEP:COST: O(1); four seam reads plus O(1) classification; no allocation, no state mutation.
// CEP:EVIDENCE: test_presence_classification_exact_boundary and the scan scenarios in tests/pci_tests.rs.
// CEP:SECURITY: The absent vendor short-circuits before any further register is trusted or stored (TM-1 fail closed).
pub fn scan_function<C: PciConfig>(cfg: &C, bdf: Bdf) -> Result<FunctionInfo, PciError> {
    let vendor = read_word(cfg, bdf, VENDOR_ID_OFFSET)?;
    if classify_presence(vendor) == Presence::Absent {
        return Err(PciError::VendorAbsent);
    }
    let device = read_word(cfg, bdf, DEVICE_ID_OFFSET)?;
    let class_raw = read_dword(cfg, bdf, CLASS_REVISION_OFFSET)?;
    let header_raw = read_word(cfg, bdf, HEADER_TYPE_OFFSET)?;
    let header_byte = (header_raw & WORD_LOW_BYTE_MASK) as u8;
    Ok(FunctionInfo {
        bdf,
        vendor,
        device,
        class: decode_class(class_raw),
        header: decode_header_type(header_byte),
        multi_function: is_multi_function(header_byte),
    })
}
