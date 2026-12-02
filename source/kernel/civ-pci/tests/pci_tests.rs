// CEP:FILE: source/kernel/civ-pci/tests/pci_tests.rs
// CEP:WHAT: Adversarial test matrix for the config-space addressing and identity model: BDF range validation and offset validation at both read widths through the typed access layer with the error display strings, presence classification at the all-ones boundary, header-type dispatch with the multi-function flag, the class-dword byte order, the absent-function scan rejection, and the full identity scan of a present function per multi-function state.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 1.2 and 5.3 make the address/offset gates and the presence-driven scan the first fail-closed boundary over untrusted caller and device input (CIV-REQ-009; threat model TM-1 device input, TM-2 malicious callers).
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation (the FakeConfig register map where used) and unwrap/expect on precondition-checked results, none in the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-pci output.
// CEP:SECURITY: Scenarios model adversarial devices (TM-1: forged vendor ids) and adversarial callers (TM-2: out-of-range addresses and offsets).
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-pci config addressing, offset validation, presence classification, and scan_function
// CEP:TEST-QUOTA: 10 scenarios per change across the five-file matrix (tests/pci_tests.rs, tests/pci_bar_tests.rs, tests/pci_bridge_tests.rs, tests/pci_msix_tests.rs, tests/pci_registry_tests.rs; split for the CC file-size bound); Kani bounded proofs per proofs.rs (5 harnesses)
// CEP:TEST-DISTRIBUTION: 9 worst-case/adversarial (90%), 1 middle (10%) across the five-file matrix; happy paths are embedded in the scan scenario (pci_tests.rs) and in the pairing, walk, placement, and match scenarios of the sibling files
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-pci output
//! Adversarial tests for the PCI config-space addressing and identity model.

use civ_pci::config::{
    classify_presence, decode_class, decode_header_type, is_multi_function, read_dword, read_word,
    scan_function, validate_dword_offset, validate_word_offset, Bdf, HeaderType, PciConfig,
    Presence, ABSENT_VENDOR_ID, DWORD_OFFSET_STEP, HEADER_TYPE_MULTI_FN_BIT,
};
use civ_pci::PciError;

const BUS_ZERO: u8 = 0;
const BUS_TOP: u8 = 255;
const DEV_INVALID: u8 = 32;
const DEV_LAST: u8 = 31;
const FN_INVALID: u8 = 8;
const FN_LAST: u8 = 7;
const OFFSET_ODD: u8 = 253;
const OFFSET_WORD_LAST: u8 = 254;
const OFFSET_DWORD_LAST: u8 = 252;
const OFFSET_UNALIGNED_DWORD: u8 = 254;
const OFFSET_WORD_UNALIGNED: u8 = 255;
const VENDOR_TEST: u16 = 0x8086;
const VENDOR_JUST_BELOW_ABSENT: u16 = 0xFFFE;
const VENDOR_ZERO: u16 = 0x0000;
const DEVICE_TEST: u16 = 0x1234;
const CLASS_DWORD_TEST: u32 = 0x0C_03_00_01;
const CLASS_SERIAL_BUS: u8 = 0x0C;
const CLASS_SERIAL_SUBCLASS: u8 = 0x03;
const CLASS_REVISION_TEST: u8 = 0x01;
const PROG_IF_ZERO: u8 = 0;
const HEADER_TYPE_PLAIN: u8 = 0x00;
const HEADER_TYPE_BRIDGE_BYTE: u8 = 0x01;
const HEADER_TYPE_RESERVED_BYTE: u8 = 0x02;
const HEADER_MULTIFUNCTION_BYTE: u8 = HEADER_TYPE_PLAIN | HEADER_TYPE_MULTI_FN_BIT;
const SLOT_ONE: usize = 1;
const SLOT_TWO: usize = 2;
const WORD_MASK_LOW: u32 = 0xFFFF;
const WORD_SHIFT_HIGH: u32 = 16;

/// An in-memory config-space backend for the read seam.
// CEP:WHAT: Defines the test backend that maps (address, offset) pairs to dword values.
// CEP:WHY: The model holds no hardware; the tests need a controllable seam that returns attacker-chosen values so every untrusted-input path is reachable (TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: Reads of unwritten registers return zero (the adversarial default, not the absent pattern).
// CEP:ASSUMES: Host test target; std Vec for the register map; offsets stored dword-aligned.
// CEP:COST: O(registers) per read; test-side only.
// CEP:EVIDENCE: every scan and walk scenario in this suite.
struct FakeConfig {
    dwords: Vec<(Bdf, u8, u32)>,
}

impl FakeConfig {
    /// Builds an empty backend.
    // CEP:WHAT: Constructs the empty fake backend.
    // CEP:WHY: Scenarios then install exactly the registers the adversary controls.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total constructor.
    // CEP:ASSUMES: Host test target.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: every scenario in this suite.
    fn new() -> Self {
        Self { dwords: Vec::new() }
    }

    /// Installs one dword register.
    // CEP:WHAT: Writes one fake register.
    // CEP:WHY: Scenarios install the untrusted values the device under test presents.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; later writes for the same slot win.
    // CEP:ASSUMES: The offset is dword-aligned.
    // CEP:COST: O(1) push.
    // CEP:EVIDENCE: every scenario in this suite.
    fn set(&mut self, bdf: Bdf, offset: u8, value: u32) {
        for entry in self.dwords.iter_mut() {
            if entry.0 == bdf && entry.1 == offset {
                entry.2 = value;
                return;
            }
        }
        self.dwords.push((bdf, offset, value));
    }

    /// Finds the installed dword for one slot.
    // CEP:WHAT: Reads the installed value or the zero default.
    // CEP:WHY: The seam must have a total, allocation-free lookup with an adversarial zero default.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; returns zero for unwritten slots.
    // CEP:ASSUMES: none.
    // CEP:COST: O(registers).
    // CEP:EVIDENCE: every scenario in this suite.
    fn find(&self, bdf: Bdf, offset: u8) -> u32 {
        for (entry_bdf, entry_offset, value) in &self.dwords {
            if *entry_bdf == bdf && *entry_offset == offset {
                return *value;
            }
        }
        0
    }
}

impl PciConfig for FakeConfig {
    // CEP:WHAT: Implements the 32-bit seam over the fake map.
    // CEP:WHY: The model's dword reads (class, BAR, capabilities) must be driven by scenario data.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; zero default for unwritten slots.
    // CEP:ASSUMES: Host test target.
    // CEP:COST: O(registers).
    // CEP:EVIDENCE: every scenario in this suite.
    fn read_u32(&self, bdf: Bdf, offset: u8) -> u32 {
        self.find(bdf, offset)
    }

    // CEP:WHAT: Implements the 16-bit seam by extracting the half of the containing dword.
    // CEP:WHY: The model's word reads (vendor, device, header type, message control) must see the same packing real hardware presents.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; zero default for unwritten slots.
    // CEP:ASSUMES: The offset is even.
    // CEP:COST: O(registers).
    // CEP:EVIDENCE: every scan and walk scenario in this suite.
    fn read_u16(&self, bdf: Bdf, offset: u8) -> u16 {
        let base = offset - offset % DWORD_OFFSET_STEP;
        let word = self.find(bdf, base);
        if offset.is_multiple_of(DWORD_OFFSET_STEP) {
            (word & WORD_MASK_LOW) as u16
        } else {
            (word >> WORD_SHIFT_HIGH) as u16
        }
    }
}

/// Builds one present function's full identity in the backend.
// CEP:WHAT: Installs vendor, device, class, and header registers for one function.
// CEP:WHY: The scan scenarios need one canonical present function plus per-scenario overrides.
// CEP:STATUS: complete
// CEP:FAILURE: none; overwrites any prior value.
// CEP:ASSUMES: Host test target; the header word packs the type byte in its low half.
// CEP:COST: O(1) four installs.
// CEP:EVIDENCE: test_presence_classification_exact_boundary.
fn install_present_function(cfg: &mut FakeConfig, bdf: Bdf, header_byte: u8) {
    let identity = u32::from(VENDOR_TEST) | (u32::from(DEVICE_TEST) << WORD_SHIFT_HIGH);
    cfg.set(bdf, 0x00, identity);
    cfg.set(bdf, 0x08, CLASS_DWORD_TEST);
    cfg.set(bdf, 0x0C, u32::from(header_byte) << WORD_SHIFT_HIGH);
}

#[test]
// CEP:ID: CS-d88
// CEP:WHAT: Rejects out-of-range devices and functions, misaligned and out-of-range offsets at both read widths, through the typed access layer and the validators, and pins the error display strings.
// CEP:WHY: The address and offset gates are the first fail-closed boundary every untrusted caller input crosses (TM-2); their exact rejection classes and fixed messages must not drift (standards Law 8).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-pci test_bdf_and_offset_validation_rejects_out_of_range.
fn test_bdf_and_offset_validation_rejects_out_of_range() {
    assert_eq!(
        Bdf::new(BUS_ZERO, DEV_INVALID, FN_LAST).unwrap_err(),
        PciError::BadDevice
    );
    assert_eq!(
        Bdf::new(BUS_ZERO, DEV_LAST, FN_INVALID).unwrap_err(),
        PciError::BadFunction
    );
    let address = Bdf::new(BUS_TOP, DEV_LAST, FN_LAST).unwrap();
    assert_eq!(
        (address.bus(), address.device(), address.function()),
        (BUS_TOP, DEV_LAST, FN_LAST)
    );

    assert!(validate_word_offset(OFFSET_WORD_LAST).is_ok());
    assert!(validate_dword_offset(OFFSET_DWORD_LAST).is_ok());
    assert_eq!(
        validate_word_offset(OFFSET_WORD_UNALIGNED).unwrap_err(),
        PciError::BadOffset
    );
    assert_eq!(
        validate_dword_offset(OFFSET_UNALIGNED_DWORD).unwrap_err(),
        PciError::BadOffset
    );
    assert_eq!(
        validate_dword_offset(OFFSET_ODD).unwrap_err(),
        PciError::BadOffset
    );

    let cfg = FakeConfig::new();
    let bdf = Bdf::new(BUS_ZERO, DEV_LAST, FN_LAST).unwrap();
    assert_eq!(
        read_word(&cfg, bdf, OFFSET_WORD_UNALIGNED).unwrap_err(),
        PciError::BadOffset
    );
    assert_eq!(
        read_dword(&cfg, bdf, OFFSET_UNALIGNED_DWORD).unwrap_err(),
        PciError::BadOffset
    );
    assert!(read_dword(&cfg, bdf, OFFSET_DWORD_LAST).is_ok());

    assert_eq!(
        PciError::BadDevice.to_string(),
        "device number exceeds the PCI device range"
    );
    assert_eq!(
        PciError::BadFunction.to_string(),
        "function number exceeds the PCI function range"
    );
    assert_eq!(
        PciError::BadOffset.to_string(),
        "config-space offset is misaligned or out of range"
    );
    assert_eq!(
        PciError::VendorAbsent.to_string(),
        "vendor id reads as the absent value"
    );
}

#[test]
// CEP:ID: CS-d89
// CEP:WHAT: Pins the presence classification at both sides of the 0xFFFF boundary, the absent scan rejection, the full identity scan of a present function (including the multi-function flag and the reserved header dispatch), and the class-dword byte order.
// CEP:WHY: design.md 1.2 bus enumeration decides which functions exist from the vendor id, and design.md 5.1 keys the registry on the decoded identity; the boundary and byte order must be exact (CIV-REQ-009; TM-1 forged vendor).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-pci test_presence_classification_exact_boundary.
fn test_presence_classification_exact_boundary() {
    assert_eq!(classify_presence(ABSENT_VENDOR_ID), Presence::Absent);
    assert_eq!(
        classify_presence(VENDOR_JUST_BELOW_ABSENT),
        Presence::Present
    );
    assert_eq!(classify_presence(VENDOR_ZERO), Presence::Present);
    assert_eq!(classify_presence(VENDOR_TEST), Presence::Present);
    assert_eq!(decode_header_type(HEADER_TYPE_PLAIN), HeaderType::Device);
    assert_eq!(
        decode_header_type(HEADER_TYPE_BRIDGE_BYTE),
        HeaderType::Bridge
    );
    assert_eq!(
        decode_header_type(HEADER_TYPE_RESERVED_BYTE),
        HeaderType::Reserved(HEADER_TYPE_RESERVED_BYTE)
    );
    assert_eq!(
        decode_header_type(HEADER_MULTIFUNCTION_BYTE),
        HeaderType::Device
    );
    assert!(is_multi_function(HEADER_MULTIFUNCTION_BYTE));
    assert!(!is_multi_function(HEADER_TYPE_PLAIN));
    let class = decode_class(CLASS_DWORD_TEST);
    assert_eq!(
        (
            class.class(),
            class.subclass(),
            class.prog_if(),
            class.revision()
        ),
        (
            CLASS_SERIAL_BUS,
            CLASS_SERIAL_SUBCLASS,
            PROG_IF_ZERO,
            CLASS_REVISION_TEST
        )
    );

    let mut cfg = FakeConfig::new();
    let absent = Bdf::new(BUS_ZERO, SLOT_ONE as u8, FN_LAST).unwrap();
    cfg.set(absent, 0x00, u32::from(ABSENT_VENDOR_ID));
    assert_eq!(
        scan_function(&cfg, absent).unwrap_err(),
        PciError::VendorAbsent
    );

    let present = Bdf::new(BUS_ZERO, SLOT_TWO as u8, BUS_ZERO).unwrap();
    install_present_function(&mut cfg, present, HEADER_TYPE_PLAIN);
    let info = scan_function(&cfg, present).unwrap();
    assert_eq!(info.bdf(), present);
    assert_eq!(info.vendor(), VENDOR_TEST);
    assert_eq!(info.device_id(), DEVICE_TEST);
    assert_eq!(info.class_code(), decode_class(CLASS_DWORD_TEST));
    assert_eq!(info.header(), HeaderType::Device);
    assert!(!info.multi_function());

    install_present_function(&mut cfg, present, HEADER_MULTIFUNCTION_BYTE);
    let multifunction = scan_function(&cfg, present).unwrap();
    assert!(multifunction.multi_function());
    assert_eq!(multifunction.header(), HeaderType::Device);
}
