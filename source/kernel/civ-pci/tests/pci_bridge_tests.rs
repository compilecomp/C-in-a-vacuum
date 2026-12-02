// CEP:FILE: source/kernel/civ-pci/tests/pci_bridge_tests.rs
// CEP:WHAT: Adversarial test matrix for the bridge model: the bus-triple rule at its boundaries, the memory and I/O window decodes with their exact granularity, capability gate, and disabled states, the record constructor validation, and the bus-tree rejections of sibling overlap, containment violation, dangling parents, and cycles with the legal nested tree accepted.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 1.2 PCI bridge management and bus enumeration require disjoint (outside ancestor chains), contained, acyclic bus trees before the allocator programs bus numbers (CIV-REQ-009; threat model TM-1 forged register sets and topologies).
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation (the FakeConfig register map where used) and unwrap/expect on precondition-checked results, none in the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-pci output.
// CEP:SECURITY: Scenarios model adversarial devices (TM-1: forged bus triples, window registers, and parent links).
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-pci bridge window decode, record constructor, and bus-tree validation
// CEP:TEST-QUOTA: 10 scenarios per change across the five-file matrix (tests/pci_tests.rs, tests/pci_bar_tests.rs, tests/pci_bridge_tests.rs, tests/pci_msix_tests.rs, tests/pci_registry_tests.rs; split for the CC file-size bound); Kani bounded proofs per proofs.rs (5 harnesses)
// CEP:TEST-DISTRIBUTION: 9 worst-case/adversarial (90%), 1 middle (10%) across the five-file matrix; happy paths are embedded in the scan scenario (pci_tests.rs) and in the pairing, walk, placement, and match scenarios of the sibling files
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-pci output
//! Adversarial tests for the PCI bridge window and bus-tree model.

use civ_pci::bridge::{
    decode_io_window, decode_memory_window, validate_bridge_tree, validate_bus_triple,
    BridgeRecord, Window,
};
use civ_pci::config::Bdf;
use civ_pci::PciError;

const BUS_ZERO: u8 = 0;
const DEV_LAST: u8 = 31;
const FN_LAST: u8 = 7;
const SLOT_ZERO: usize = 0;
const SLOT_ONE: usize = 1;
const SLOT_TWO: usize = 2;
const BRIDGE_TRIPLE_OK: (u8, u8, u8) = (0, 1, 1);
const BRIDGE_TRIPLE_EQUAL_PRIMARY: (u8, u8, u8) = (0, 0, 1);
const BRIDGE_TRIPLE_INVERTED: (u8, u8, u8) = (0, 2, 1);
const BRIDGE_TRIPLE_BACKWARD: (u8, u8, u8) = (5, 3, 8);
const BRIDGE_TRIPLE_SPAN: (u8, u8, u8) = (0, 1, 255);
const BRIDGE_MEM_BASE_REG: u16 = 0x1230;
const BRIDGE_MEM_LIMIT_REG: u16 = 0x1240;
const BRIDGE_MEM_BASE_DECODED: u32 = 0x1230_0000;
const BRIDGE_MEM_LIMIT_DECODED: u32 = 0x124F_FFFF;
const BRIDGE_MEM_DISABLED_BASE: u16 = 0x5000;
const BRIDGE_MEM_DISABLED_LIMIT: u16 = 0x4000;
const BRIDGE_IO_BASE_REG: u8 = 0x11;
const BRIDGE_IO_LIMIT_REG: u8 = 0x11;
const BRIDGE_IO_UPPER_ZERO: u16 = 0x0000;
const BRIDGE_IO_BASE_DECODED: u32 = 0x0000_1000;
const BRIDGE_IO_LIMIT_DECODED: u32 = 0x0000_1FFF;
const BRIDGE_IO_NO_CAP_REG: u8 = 0x10;
const BRIDGE_IO_GRANULARITY_MASK: u32 = 0xFFF;
const BRIDGE_MEM_GRANULARITY_MASK: u32 = 0xF_FFFF;
const TREE_ROOT_BUS: u8 = 0;
const TREE_ROOT_SECONDARY: u8 = 1;
const TREE_ROOT_SUBORDINATE: u8 = 5;
const TREE_CHILD_PRIMARY: u8 = 1;
const TREE_CHILD_SECONDARY: u8 = 2;
const TREE_CHILD_SUBORDINATE: u8 = 5;
const TREE_SIBLING_PRIMARY: u8 = 0;
const TREE_SIBLING_SECONDARY: u8 = 2;
const TREE_SIBLING_SUBORDINATE: u8 = 3;
const TREE_STRAY_PRIMARY: u8 = 6;
const TREE_STRAY_SECONDARY: u8 = 7;
const TREE_STRAY_SUBORDINATE: u8 = 9;
const TREE_PARENT_ROOT: usize = 0;
const TREE_PARENT_DANGLING: usize = 7;
const MATCH_INDEX_ONE: usize = 1;
const MATCH_INDEX_ZERO: usize = 0;

#[test]
// CEP:ID: CS-d93
// CEP:WHAT: Pins the bus-triple rule at its boundaries, the memory and I/O window decodes with their exact granularity and disabled states, and the record constructor's triple validation.
// CEP:WHY: design.md 1.2 PCI bridge management decodes windows before the allocator programs them (ticket CEP-130); the triple rule and granularities must be exact over forged registers (TM-1; CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-pci test_bridge_windows_decode_granularity_and_triplet.
fn test_bridge_windows_decode_granularity_and_triplet() {
    assert!(
        validate_bus_triple(BRIDGE_TRIPLE_OK.0, BRIDGE_TRIPLE_OK.1, BRIDGE_TRIPLE_OK.2).is_ok()
    );
    assert!(validate_bus_triple(
        BRIDGE_TRIPLE_SPAN.0,
        BRIDGE_TRIPLE_SPAN.1,
        BRIDGE_TRIPLE_SPAN.2
    )
    .is_ok());
    assert_eq!(
        validate_bus_triple(
            BRIDGE_TRIPLE_EQUAL_PRIMARY.0,
            BRIDGE_TRIPLE_EQUAL_PRIMARY.1,
            BRIDGE_TRIPLE_EQUAL_PRIMARY.2
        )
        .unwrap_err(),
        PciError::BridgeWindowInvalid
    );
    assert_eq!(
        validate_bus_triple(
            BRIDGE_TRIPLE_INVERTED.0,
            BRIDGE_TRIPLE_INVERTED.1,
            BRIDGE_TRIPLE_INVERTED.2
        )
        .unwrap_err(),
        PciError::BridgeWindowInvalid
    );
    assert_eq!(
        validate_bus_triple(
            BRIDGE_TRIPLE_BACKWARD.0,
            BRIDGE_TRIPLE_BACKWARD.1,
            BRIDGE_TRIPLE_BACKWARD.2
        )
        .unwrap_err(),
        PciError::BridgeWindowInvalid
    );

    let memory = decode_memory_window(BRIDGE_MEM_BASE_REG, BRIDGE_MEM_LIMIT_REG);
    assert!(memory.is_open());
    assert_eq!(memory.base(), BRIDGE_MEM_BASE_DECODED);
    assert_eq!(memory.limit(), BRIDGE_MEM_LIMIT_DECODED);
    assert_eq!(memory.base() & BRIDGE_MEM_GRANULARITY_MASK, 0);
    assert_eq!(
        memory.limit() & BRIDGE_MEM_GRANULARITY_MASK,
        BRIDGE_MEM_GRANULARITY_MASK
    );
    let disabled = decode_memory_window(BRIDGE_MEM_DISABLED_BASE, BRIDGE_MEM_DISABLED_LIMIT);
    assert!(!disabled.is_open());

    let io = decode_io_window(
        BRIDGE_IO_BASE_REG,
        BRIDGE_IO_LIMIT_REG,
        BRIDGE_IO_UPPER_ZERO,
        BRIDGE_IO_UPPER_ZERO,
    );
    assert!(io.is_open());
    assert_eq!(io.base(), BRIDGE_IO_BASE_DECODED);
    assert_eq!(io.limit(), BRIDGE_IO_LIMIT_DECODED);
    assert_eq!(io.base() & BRIDGE_IO_GRANULARITY_MASK, 0);
    assert_eq!(
        io.limit() & BRIDGE_IO_GRANULARITY_MASK,
        BRIDGE_IO_GRANULARITY_MASK
    );
    let no_cap = decode_io_window(
        BRIDGE_IO_NO_CAP_REG,
        BRIDGE_IO_LIMIT_REG,
        BRIDGE_IO_UPPER_ZERO,
        BRIDGE_IO_UPPER_ZERO,
    );
    assert!(!no_cap.is_open());
    assert!(!Window::closed().is_open());

    let bdf = Bdf::new(BUS_ZERO, DEV_LAST, FN_LAST).unwrap();
    assert!(BridgeRecord::new(
        bdf,
        BRIDGE_TRIPLE_OK.0,
        BRIDGE_TRIPLE_OK.1,
        BRIDGE_TRIPLE_OK.2
    )
    .is_ok());
    assert_eq!(
        BridgeRecord::new(
            bdf,
            BRIDGE_TRIPLE_INVERTED.0,
            BRIDGE_TRIPLE_INVERTED.1,
            BRIDGE_TRIPLE_INVERTED.2
        )
        .unwrap_err(),
        PciError::BridgeWindowInvalid
    );
}

#[test]
// CEP:ID: CS-d94
// CEP:WHAT: Accepts a valid nested tree (ancestor overlap is legal), then rejects sibling window overlap, a child window outside its parent's window, a dangling parent index, and a two-bridge parent cycle.
// CEP:WHY: design.md 1.2 bus enumeration and PCI bridge management require disjoint (outside ancestor chains), contained, and acyclic bus trees before the allocator programs bus numbers (TM-1; CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-pci test_bridge_tree_rejects_overlap_containment_and_cycle.
fn test_bridge_tree_rejects_overlap_containment_and_cycle() {
    let root_bdf = Bdf::new(BUS_ZERO, SLOT_ZERO as u8, BUS_ZERO).unwrap();
    let child_bdf = Bdf::new(TREE_ROOT_SECONDARY, SLOT_ZERO as u8, BUS_ZERO).unwrap();
    let sibling_bdf = Bdf::new(BUS_ZERO, SLOT_ONE as u8, BUS_ZERO).unwrap();
    let stray_bdf = Bdf::new(BUS_ZERO, SLOT_TWO as u8, BUS_ZERO).unwrap();

    let root = BridgeRecord::new(
        root_bdf,
        TREE_ROOT_BUS,
        TREE_ROOT_SECONDARY,
        TREE_ROOT_SUBORDINATE,
    )
    .unwrap();
    let mut child = BridgeRecord::new(
        child_bdf,
        TREE_CHILD_PRIMARY,
        TREE_CHILD_SECONDARY,
        TREE_CHILD_SUBORDINATE,
    )
    .unwrap();
    child.set_parent(Some(TREE_PARENT_ROOT));
    let valid_root = root;
    let valid_child = child;
    assert!(validate_bridge_tree(&[valid_root, valid_child]).is_ok());

    let sibling = BridgeRecord::new(
        sibling_bdf,
        TREE_SIBLING_PRIMARY,
        TREE_SIBLING_SECONDARY,
        TREE_SIBLING_SUBORDINATE,
    )
    .unwrap();
    assert_eq!(
        validate_bridge_tree(&[root, sibling]).unwrap_err(),
        PciError::BridgeOverlap
    );

    let stray = BridgeRecord::new(
        stray_bdf,
        TREE_STRAY_PRIMARY,
        TREE_STRAY_SECONDARY,
        TREE_STRAY_SUBORDINATE,
    )
    .unwrap();
    let mut stray_child = stray;
    stray_child.set_parent(Some(TREE_PARENT_ROOT));
    assert_eq!(
        validate_bridge_tree(&[root, stray_child]).unwrap_err(),
        PciError::BridgeWindowInvalid
    );

    let mut dangling = BridgeRecord::new(
        child_bdf,
        TREE_CHILD_PRIMARY,
        TREE_CHILD_SECONDARY,
        TREE_CHILD_SUBORDINATE,
    )
    .unwrap();
    dangling.set_parent(Some(TREE_PARENT_DANGLING));
    assert_eq!(
        validate_bridge_tree(&[root, dangling]).unwrap_err(),
        PciError::BridgeWindowInvalid
    );

    let mut cyclic = root;
    cyclic.set_parent(Some(MATCH_INDEX_ONE));
    let mut cyclic_child = child;
    cyclic_child.set_parent(Some(TREE_PARENT_ROOT));
    assert_eq!(
        validate_bridge_tree(&[cyclic, cyclic_child]).unwrap_err(),
        PciError::BridgeCycleDetected
    );

    let mut self_parent = BridgeRecord::new(
        root_bdf,
        TREE_ROOT_BUS,
        TREE_ROOT_SECONDARY,
        TREE_ROOT_SUBORDINATE,
    )
    .unwrap();
    self_parent.set_parent(Some(MATCH_INDEX_ZERO));
    assert_eq!(
        validate_bridge_tree(&[self_parent]).unwrap_err(),
        PciError::BridgeCycleDetected
    );
    assert_eq!(root.secondary(), TREE_ROOT_SECONDARY);
    assert_eq!(child.primary(), TREE_CHILD_PRIMARY);
    assert_eq!(root.parent(), None);
}
