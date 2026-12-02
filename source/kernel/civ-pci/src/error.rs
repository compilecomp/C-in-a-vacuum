// CEP:FILE: source/kernel/civ-pci/src/error.rs
// CEP:WHAT: Error enum for the PCI enumeration and configuration-space model covering every failure mode of its public API: BDF addressing, register-offset validation, presence classification, BAR decode and sizing, bridge bus-window and tree validation, the MSI-X capability walk and table placement, and the device registry.
// CEP:WHY: Standards Law 6 requires explicit, bounded failure behavior, and design.md 5.3 requires device input to be treated as untrusted; one total error enum makes every untrusted config-space rejection nameable at call sites and in proofs instead of a panic or a silent acceptance (CIV-REQ-009).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The type itself represents failures; constructing a value has no failure path. Display never panics and never allocates.
// CEP:ASSUMES: none; the enum is total over its variants.
// CEP:COST: O(1) construction; Display is O(message length), longest message 37 bytes (BridgeWindowInvalid); no allocation.
// CEP:EVIDENCE: display assertions and per-arm rejections across the tests/pci_*_tests.rs matrix.
// CEP:SECURITY: Error variants leak no kernel state and no config-space content beyond the classification itself; messages are fixed strings (design.md CIV-REQ-009; threat model TM-1 device input rejected, never echoed).

//! Failure modes of the PCI enumeration and configuration-space model.

use core::fmt;

/// Every failure the PCI model can report.
///
/// No variant indicates a panic path; all are returned values. The set is
/// closed: new failure modes require a new variant plus a registry update
/// (design.md 0.3 completeness rule). Every variant is reachable through
/// the public API and rejected by at least one adversarial test.
// CEP:WHAT: The closed error taxonomy of the PCI enumeration model.
// CEP:WHY: One total error enum makes every config-space, BAR, bridge, MSI-X, and registry failure nameable at call sites and in proofs, satisfying the bounded-failure law for untrusted device input.
// CEP:STATUS: complete
// CEP:FAILURE: none; the type represents failures and has no failure path of its own.
// CEP:ASSUMES: none; the variant set is total over the declared failure modes.
// CEP:COST: O(1) construction; Display is O(longest message 37 bytes); no allocation.
// CEP:EVIDENCE: per-arm rejections across the tests/pci_*_tests.rs matrix.
// CEP:SECURITY: Variants leak no config-space values; messages are fixed strings (TM-1).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum PciError {
    /// The device number exceeds the PCI limit (device 0..=31).
    BadDevice,
    /// The function number exceeds the PCI limit (function 0..=7).
    BadFunction,
    /// A register offset is misaligned, outside the 256-byte config space, or a capability pointer points into the standard header.
    BadOffset,
    /// The function's vendor id read back as the absent value 0xFFFF.
    VendorAbsent,
    /// A BAR size probe read back zero in every address bit (an absent window or a forged answer).
    BarSizeZero,
    /// A decoded BAR size is not a power of two.
    BarNotPowerOfTwo,
    /// A BAR base is not aligned to the decoded size.
    MisalignedBar,
    /// A 64-bit BAR occupies the last BAR slot, so its upper dword does not exist.
    Bar64Truncated,
    /// A 32-bit memory BAR window extends beyond the 4-GB decode space.
    Bar32BeyondDecode,
    /// A 64-bit BAR window end is not representable (base + size overflows u64).
    BarWindowOverflow,
    /// A bridge bus-number triple or parent containment is invalid, or a parent index is outside the collected list.
    BridgeWindowInvalid,
    /// Two bridges have overlapping secondary-bus windows.
    BridgeOverlap,
    /// Following parent links in the collected bridge list never terminates.
    BridgeCycleDetected,
    /// The capability walk exceeded the bounded step count, so the chain must revisit a capability.
    CapLoopDetected,
    /// The MSI-X table's BAR index has no decoded BAR behind it.
    MsixBadBir,
    /// The MSI-X table does not fit inside the decoded BAR window, or the placement arithmetic overflowed.
    MsixOutsideBar,
    /// The device registry backing store has no free slot.
    RegistryFull,
    /// A device with the same bus/device/function triple is already registered.
    DuplicateDevice,
}

impl fmt::Display for PciError {
    // CEP:WHAT: Renders each error variant as a fixed, allocation-free description.
    // CEP:WHY: Kernel diagnostics need human-readable PCI failures without heap formatting (standards 25.3.1); fixed strings keep cost bounded and deterministic, and keep untrusted config-space values out of the message stream.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; Display::fmt is total over all variants and writes into the caller-provided formatter.
    // CEP:ASSUMES: The formatter backend does not panic; guaranteed by the core::fmt contract for core formatters.
    // CEP:COST: O(length of one fixed message); longest message 37 bytes (BridgeWindowInvalid); no allocation, no locks.
    // CEP:EVIDENCE: display assertions in test_bdf_and_offset_validation_rejects_out_of_range in tests/pci_tests.rs.
    // CEP:SECURITY: Messages are fixed strings; no device-supplied value is interpolated (TM-1).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            PciError::BadDevice => "device number exceeds the PCI device range",
            PciError::BadFunction => "function number exceeds the PCI function range",
            PciError::BadOffset => "config-space offset is misaligned or out of range",
            PciError::VendorAbsent => "vendor id reads as the absent value",
            PciError::BarSizeZero => "BAR size probe read back zero",
            PciError::BarNotPowerOfTwo => "BAR size is not a power of two",
            PciError::MisalignedBar => "BAR base is not aligned to its size",
            PciError::Bar64Truncated => "64-bit BAR has no upper dword slot",
            PciError::Bar32BeyondDecode => "32-bit BAR window exceeds the 4-GB decode space",
            PciError::BarWindowOverflow => "BAR window end is not representable",
            PciError::BridgeWindowInvalid => "bridge bus window is invalid",
            PciError::BridgeOverlap => "bridge secondary windows overlap",
            PciError::BridgeCycleDetected => "bridge parent chain never terminates",
            PciError::CapLoopDetected => "capability chain revisits a capability",
            PciError::MsixBadBir => "MSI-X table BAR index has no decoded BAR",
            PciError::MsixOutsideBar => "MSI-X table does not fit its BAR window",
            PciError::RegistryFull => "device registry has no free slot",
            PciError::DuplicateDevice => "bus/device/function already registered",
        };
        f.write_str(message)
    }
}

impl core::error::Error for PciError {}
