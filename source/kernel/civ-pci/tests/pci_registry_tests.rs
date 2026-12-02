// CEP:FILE: source/kernel/civ-pci/tests/pci_registry_tests.rs
// CEP:WHAT: Adversarial test matrix for the device registry and driver matching: the duplicate and full rejections with transactional lengths, the lookup boundaries, the record mutation carrying a decoded BAR set, and the deterministic two-tier match with its narrowed, wrong-class, wrong-vendor, and empty-table arms.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 5.1 device registry and driver matching require uniqueness, bounded capacity, and a reproducible binding order (CIV-REQ-009; threat model TM-1 shadowing attempt, TM-2 overflowing inserts).
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation (the FakeConfig register map where used) and unwrap/expect on precondition-checked results, none in the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-pci output.
// CEP:SECURITY: Scenarios model adversarial callers (TM-2: duplicate and overflowing inserts) and a sloppy rule table (TM-2 over-broad wildcard rules).
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-pci DeviceRegistry insert/find/get and match_driver determinism
// CEP:TEST-QUOTA: 10 scenarios per change across the five-file matrix (tests/pci_tests.rs, tests/pci_bar_tests.rs, tests/pci_bridge_tests.rs, tests/pci_msix_tests.rs, tests/pci_registry_tests.rs; split for the CC file-size bound); Kani bounded proofs per proofs.rs (5 harnesses)
// CEP:TEST-DISTRIBUTION: 9 worst-case/adversarial (90%), 1 middle (10%) across the five-file matrix; happy paths are embedded in the scan scenario (pci_tests.rs) and in the pairing, walk, placement, and match scenarios of the sibling files
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-pci output
//! Adversarial tests for the PCI device registry and driver matching model.

use civ_pci::bar::{decode_bars, BarProbe};
use civ_pci::config::{Bdf, ClassCode, HeaderType};
use civ_pci::registry::{match_driver, DeviceRecord, DeviceRegistry, DriverRule};
use civ_pci::PciError;

const BUS_ZERO: u8 = 0;
const BUS_TOP: u8 = 255;
const FN_LAST: u8 = 7;
const VENDOR_TEST: u16 = 0x8086;
const VENDOR_OTHER: u16 = 0x10DE;
const DEVICE_TEST: u16 = 0x1234;
const DEVICE_OTHER: u16 = 0x9999;
const CLASS_REVISION_TEST: u8 = 0x01;
const CLASS_ETHERNET: u8 = 0x02;
const CLASS_ETHERNET_SUBCLASS: u8 = 0x00;
const CLASS_DISPLAY: u8 = 0x03;
const CLASS_DISPLAY_SUBCLASS: u8 = 0x00;
const PROG_IF_ZERO: u8 = 0;
const READBACK_4K: u32 = 0xFFFF_F000;
const BAR_VALUE_4K_BASE: u32 = 0x2000;
const SLOT_ZERO: usize = 0;
const SLOT_ONE: usize = 1;
const SLOT_TWO: usize = 2;
const REGISTRY_SLOTS: usize = 3;
const MATCH_INDEX_ONE: usize = 1;
const MATCH_INDEX_ZERO: usize = 0;

/// Builds one record with the given identity.
// CEP:WHAT: Constructs a device record for registry scenarios.
// CEP:WHY: The registry scenarios need records with controllable vendor, device, and class for the match tiers.
// CEP:STATUS: complete
// CEP:FAILURE: none; total helper.
// CEP:ASSUMES: Host test target.
// CEP:COST: O(1).
// CEP:EVIDENCE: test_registry_insert_duplicate_full_and_driver_match.
fn make_record(bdf: Bdf, vendor: u16, device: u16, class: u8, subclass: u8) -> DeviceRecord {
    DeviceRecord::new(
        bdf,
        vendor,
        device,
        ClassCode::from_parts(class, subclass, PROG_IF_ZERO, CLASS_REVISION_TEST),
        HeaderType::Device,
    )
}

#[test]
// CEP:ID: CS-d97
// CEP:WHAT: Rejects the fourth insert into a three-slot registry and a duplicate address (both transactional), pins the lookups, and pins the deterministic driver match: the exact tier wins regardless of table position, the class tier matches after it, narrowed exact rules honor their class constraint, and mismatched vendors match nothing.
// CEP:WHY: design.md 5.1 device registry and driver matching require uniqueness, bounded capacity, and a reproducible binding order (CIV-REQ-009; TM-1 shadowing attempt, TM-2 overflowing inserts).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-pci test_registry_insert_duplicate_full_and_driver_match.
fn test_registry_insert_duplicate_full_and_driver_match() {
    let first = Bdf::new(BUS_ZERO, SLOT_ZERO as u8, BUS_ZERO).unwrap();
    let second = Bdf::new(BUS_ZERO, SLOT_ONE as u8, BUS_ZERO).unwrap();
    let third = Bdf::new(BUS_TOP, SLOT_TWO as u8, FN_LAST).unwrap();
    let fourth = Bdf::new(BUS_TOP, SLOT_TWO as u8, BUS_ZERO).unwrap();

    let mut slots = [None; REGISTRY_SLOTS];
    let mut registry = DeviceRegistry::new(&mut slots);
    assert!(registry.is_empty());
    assert_eq!(registry.len(), 0);
    assert!(registry
        .insert(make_record(
            first,
            VENDOR_TEST,
            DEVICE_TEST,
            CLASS_ETHERNET,
            CLASS_ETHERNET_SUBCLASS
        ))
        .is_ok());
    assert!(registry
        .insert(make_record(
            second,
            VENDOR_TEST,
            DEVICE_OTHER,
            CLASS_ETHERNET,
            CLASS_ETHERNET_SUBCLASS
        ))
        .is_ok());
    assert_eq!(registry.len(), SLOT_TWO);
    assert_eq!(
        registry
            .insert(make_record(
                first,
                VENDOR_TEST,
                DEVICE_TEST,
                CLASS_ETHERNET,
                CLASS_ETHERNET_SUBCLASS
            ))
            .unwrap_err(),
        PciError::DuplicateDevice
    );
    assert_eq!(registry.len(), SLOT_TWO);
    assert!(registry
        .insert(make_record(
            third,
            VENDOR_OTHER,
            DEVICE_TEST,
            CLASS_DISPLAY,
            CLASS_DISPLAY_SUBCLASS
        ))
        .is_ok());
    assert_eq!(registry.len(), REGISTRY_SLOTS);
    assert_eq!(
        registry
            .insert(make_record(
                fourth,
                VENDOR_TEST,
                DEVICE_TEST,
                CLASS_ETHERNET,
                CLASS_ETHERNET_SUBCLASS
            ))
            .unwrap_err(),
        PciError::RegistryFull
    );
    assert_eq!(registry.len(), REGISTRY_SLOTS);
    assert_eq!(registry.get(REGISTRY_SLOTS), None);
    assert!(registry.get(SLOT_ZERO).is_some());
    assert!(registry.find(first).is_some());
    assert!(registry.find(fourth).is_none());

    let record = registry.find(first).unwrap();
    assert_eq!(record.vendor(), VENDOR_TEST);
    assert_eq!(record.device_id(), DEVICE_TEST);
    assert_eq!(record.bars().count(), 0);
    let mut bars = *registry.find(first).unwrap();
    bars.set_bars(decode_bars(&[BarProbe::new(BAR_VALUE_4K_BASE, READBACK_4K)]).unwrap());
    assert_eq!(bars.bars().count(), SLOT_ONE);

    let device = make_record(
        first,
        VENDOR_TEST,
        DEVICE_TEST,
        CLASS_ETHERNET,
        CLASS_ETHERNET_SUBCLASS,
    );
    let class_first = [
        DriverRule::by_class(VENDOR_TEST, CLASS_ETHERNET, CLASS_ETHERNET_SUBCLASS),
        DriverRule::exact(VENDOR_TEST, DEVICE_TEST),
    ];
    assert_eq!(match_driver(&device, &class_first), Some(MATCH_INDEX_ONE));
    let exact_missing = [
        DriverRule::exact(VENDOR_TEST, DEVICE_OTHER),
        DriverRule::by_class(VENDOR_TEST, CLASS_ETHERNET, CLASS_ETHERNET_SUBCLASS),
    ];
    assert_eq!(match_driver(&device, &exact_missing), Some(MATCH_INDEX_ONE));
    let narrowed = [DriverRule::exact_with_class(
        VENDOR_TEST,
        DEVICE_TEST,
        CLASS_ETHERNET,
        CLASS_ETHERNET_SUBCLASS,
    )];
    assert_eq!(match_driver(&device, &narrowed), Some(MATCH_INDEX_ZERO));
    let narrowed_wrong_class = [DriverRule::exact_with_class(
        VENDOR_TEST,
        DEVICE_TEST,
        CLASS_DISPLAY,
        CLASS_DISPLAY_SUBCLASS,
    )];
    assert_eq!(match_driver(&device, &narrowed_wrong_class), None);
    let wrong_vendor = [
        DriverRule::exact(VENDOR_OTHER, DEVICE_TEST),
        DriverRule::by_class(VENDOR_OTHER, CLASS_ETHERNET, CLASS_ETHERNET_SUBCLASS),
    ];
    assert_eq!(match_driver(&device, &wrong_vendor), None);
    let empty_table: [DriverRule; 0] = [];
    assert_eq!(match_driver(&device, &empty_table), None);
}
