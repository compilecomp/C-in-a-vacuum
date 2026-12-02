// CEP:FILE: source/kernel/civ-pci/tests/pci_msix_tests.rs
// CEP:WHAT: Adversarial test matrix for the MSI-X model: the capability walk through its terminators, the found capability with decoded control, loop detection on back-pointing chains, misaligned and below-header pointer rejections, the table-register-past-space rejection, and the table placement at the window boundary with the off-by-one, unresolved-BIR, and overflow rejections plus the pure fit predicate boundaries.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 1.2 MSI/MSI-X configuration requires locating MSI-X through an untrusted capability chain and placing the table inside its BAR before vector programming (CIV-REQ-009; threat model TM-1 forged chains and table registers).
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation (the FakeConfig register map where used) and unwrap/expect on precondition-checked results, none in the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-pci output.
// CEP:SECURITY: Scenarios model adversarial devices (TM-1: cyclic capability chains, forged pointers, out-of-window tables, near-ceiling offsets).
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-pci find_msix capability walk and place_msix_table placement
// CEP:TEST-QUOTA: 10 scenarios per change across the five-file matrix (tests/pci_tests.rs, tests/pci_bar_tests.rs, tests/pci_bridge_tests.rs, tests/pci_msix_tests.rs, tests/pci_registry_tests.rs; split for the CC file-size bound); Kani bounded proofs per proofs.rs (5 harnesses)
// CEP:TEST-DISTRIBUTION: 9 worst-case/adversarial (90%), 1 middle (10%) across the five-file matrix; happy paths are embedded in the scan scenario (pci_tests.rs) and in the pairing, walk, placement, and match scenarios of the sibling files
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-pci output
//! Adversarial tests for the PCI MSI-X capability walk and table placement model.

use civ_pci::bar::{decode_bars, BarProbe};
use civ_pci::config::{Bdf, PciConfig, DWORD_OFFSET_STEP};
use civ_pci::msix::{decode_msix_cap, find_msix, place_msix_table, MsixCap};
use civ_pci::PciError;

const BUS_ZERO: u8 = 0;
const DEV_LAST: u8 = 31;
const FN_LAST: u8 = 7;
const OFFSET_HEADER: u8 = 2;
const READBACK_4K: u32 = 0xFFFF_F000;
const READBACK_HI_ALL_ONES: u32 = 0xFFFF_FFFF;
const SIZE_4K: u64 = 0x1000;
const SIZE_16B: u64 = 0x10;
const SIZE_1M: u64 = 0x10_0000;
const SIZE_16M: u64 = 0x100_0000;
const BAR_VALUE_4K_BASE: u32 = 0x2000;
const BAR64_VALUE_HI_TOP: u32 = 0xFFFF_FFFF;
const BAR64_VALUE_LO_1M: u32 = 0xFFE0_0000;
const BAR64_READBACK_LO_1M: u32 = 0xFFF0_0000;
const SLOT_ZERO: usize = 0;
const BIR_ABSENT: u8 = 3;
const MSIX_TABLE_REG_BIR_ZERO: u32 = 0x0000_0000;
const MSIX_TABLE_REG_OFFSET_FIT: u32 = 0x0000_0FF0;
const MSIX_TABLE_REG_OFFSET_NEAR_TOP: u32 = 0xFFFF_FFF8;
const MSIX_CONTROL_SEVEN: u16 = 0x0007;
const MSIX_CONTROL_255: u16 = 0x00FF;
const MSIX_CONTROL_MASKED: u16 = 0x4007;
const MSIX_ENTRIES_EIGHT: u16 = 8;
const MSIX_ENTRIES_256: u16 = 256;
const CAP_DWORD_VENDOR: u32 = 0x0000_5009;
const CAP_DWORD_MSIX_CONTROL: u32 = ((MSIX_CONTROL_MASKED as u32) << 16) | 0x0000_0011;
const CAP_DWORD_MSIX_END: u32 = ((MSIX_CONTROL_SEVEN as u32) << 16) | 0x0000_0011;
const CAP_DWORD_MID: u32 = 0x0000_600A;
const CAP_DWORD_LOOP_BACK: u32 = 0x0000_4010;
const CAP_DWORD_NEXT_MISALIGNED: u32 = 0x0000_4109;
const CAP_DWORD_NEXT_LOW: u32 = 0x0000_2010;
const CAP_PTR_MSIX_TERMINATED: u32 = 0x8000_0000;
const CAP_PTR_EMPTY: u32 = 0x0000_0000;
const CAP_PTR_AT_0X40: u32 = 0x0000_0040;
const CAP_PTR_AT_0XFC: u32 = 0x0000_00FC;
const MSIX_TABLE_REG_AT_0X54: u32 = 0x0000_0000;
const MSIX_TABLE_REG_AT_0X100: u32 = 0x0000_0000;
const CAP_POSITION_A: u8 = 0x40;
const CAP_POSITION_B: u8 = 0x50;
const CAP_POSITION_C: u8 = 0x60;
const CAP_POSITION_END: u8 = 0xFC;
const WORD_MASK_LOW: u32 = 0xFFFF;
const WORD_SHIFT_HIGH: u32 = 16;

/// An in-memory config-space backend for the read seam.
// CEP:WHAT: Defines the test backend that maps (address, offset) pairs to dword values.
// CEP:WHY: The model holds no hardware; the tests need a controllable seam that returns attacker-chosen values so every untrusted-input path is reachable (TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: Reads of unwritten registers return zero (the adversarial default, not the absent pattern).
// CEP:ASSUMES: Host test target; std Vec for the register map; offsets stored dword-aligned.
// CEP:COST: O(registers) per read; test-side only.
// CEP:EVIDENCE: every walk scenario in this suite.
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
    // CEP:WHY: The model's dword reads (capability headers, table registers) must be driven by scenario data.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; zero default for unwritten slots.
    // CEP:ASSUMES: Host test target.
    // CEP:COST: O(registers).
    // CEP:EVIDENCE: every scenario in this suite.
    fn read_u32(&self, bdf: Bdf, offset: u8) -> u32 {
        self.find(bdf, offset)
    }

    // CEP:WHAT: Implements the 16-bit seam by extracting the half of the containing dword.
    // CEP:WHY: The model's word reads (message control) must see the same packing real hardware presents.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; zero default for unwritten slots.
    // CEP:ASSUMES: The offset is even.
    // CEP:COST: O(registers).
    // CEP:EVIDENCE: every walk scenario in this suite.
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

#[test]
// CEP:ID: CS-d95
// CEP:WHAT: Walks the capability chain: the bit-31 terminator and the empty head return None, a two-capability chain finds MSI-X with the decoded message control, a back-pointing chain returns CapLoopDetected, misaligned and below-header next pointers return BadOffset, and a capability at the space end rejects its table register past the space.
// CEP:WHY: design.md 1.2 MSI/MSI-X configuration and PCIe capability discovery locate MSI-X through device-controlled pointers; the bounded walk must terminate on forged chains (TM-1; CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the fake backend packs (id, next, message control) into the capability dwords.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-pci test_msix_walk_terminates_and_detects_loops.
fn test_msix_walk_terminates_and_detects_loops() {
    let bdf = Bdf::new(BUS_ZERO, DEV_LAST, FN_LAST).unwrap();

    let mut terminated = FakeConfig::new();
    terminated.set(bdf, 0x34, CAP_PTR_MSIX_TERMINATED);
    assert_eq!(find_msix(&terminated, bdf).unwrap(), None);

    let mut empty = FakeConfig::new();
    empty.set(bdf, 0x34, CAP_PTR_EMPTY);
    assert_eq!(find_msix(&empty, bdf).unwrap(), None);

    let mut found = FakeConfig::new();
    found.set(bdf, 0x34, CAP_PTR_AT_0X40);
    found.set(bdf, CAP_POSITION_A, CAP_DWORD_VENDOR);
    found.set(bdf, CAP_POSITION_B, CAP_DWORD_MSIX_CONTROL);
    found.set(bdf, 0x54, MSIX_TABLE_REG_AT_0X54);
    let cap = find_msix(&found, bdf).unwrap().unwrap();
    assert_eq!(
        cap,
        decode_msix_cap(MSIX_CONTROL_MASKED, MSIX_TABLE_REG_AT_0X54)
    );
    assert_eq!(cap.entry_count(), MSIX_ENTRIES_EIGHT);
    assert!(cap.function_masked());
    assert_eq!(cap.table_bir(), BUS_ZERO);
    assert_eq!(cap.table_offset(), 0);

    let mut looped = FakeConfig::new();
    looped.set(bdf, 0x34, CAP_PTR_AT_0X40);
    looped.set(bdf, CAP_POSITION_A, CAP_DWORD_VENDOR);
    looped.set(bdf, CAP_POSITION_B, CAP_DWORD_MID);
    looped.set(bdf, CAP_POSITION_C, CAP_DWORD_LOOP_BACK);
    assert_eq!(
        find_msix(&looped, bdf).unwrap_err(),
        PciError::CapLoopDetected
    );

    let mut misaligned = FakeConfig::new();
    misaligned.set(bdf, 0x34, CAP_PTR_AT_0X40);
    misaligned.set(bdf, CAP_POSITION_A, CAP_DWORD_NEXT_MISALIGNED);
    assert_eq!(
        find_msix(&misaligned, bdf).unwrap_err(),
        PciError::BadOffset
    );

    let mut low = FakeConfig::new();
    low.set(bdf, 0x34, CAP_PTR_AT_0X40);
    low.set(bdf, CAP_POSITION_A, CAP_DWORD_NEXT_LOW);
    assert_eq!(find_msix(&low, bdf).unwrap_err(), PciError::BadOffset);

    let mut at_end = FakeConfig::new();
    at_end.set(bdf, 0x34, CAP_PTR_AT_0XFC);
    at_end.set(bdf, CAP_POSITION_END, CAP_DWORD_MSIX_END);
    at_end.set(bdf, 0x54, MSIX_TABLE_REG_AT_0X100);
    assert_eq!(find_msix(&at_end, bdf).unwrap_err(), PciError::BadOffset);

    let plain = decode_msix_cap(MSIX_CONTROL_SEVEN, MSIX_TABLE_REG_BIR_ZERO);
    assert_eq!(plain.entry_count(), MSIX_ENTRIES_EIGHT);
    assert!(!plain.function_masked());
    let _unused: MsixCap = plain;
}

#[test]
// CEP:ID: CS-d96
// CEP:WHAT: Places the MSI-X table exactly at the BAR window boundary, rejects an off-by-one fit, a BIR with no decoded BAR, and a table whose arithmetic overflows, and pins the pure fit predicate's boundaries including the overflow arm.
// CEP:WHY: design.md 1.2 MSI/MSI-X configuration requires the table inside its BAR before vector programming (ticket CEP-131); the fit arithmetic must be exact and overflow-safe over forged registers (TM-1; CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-pci test_msix_table_placement_fits_and_rejects.
fn test_msix_table_placement_fits_and_rejects() {
    let probes = [BarProbe::new(BAR_VALUE_4K_BASE, READBACK_4K)];
    let bars = decode_bars(&probes).unwrap();

    let exact = decode_msix_cap(MSIX_CONTROL_255, MSIX_TABLE_REG_BIR_ZERO);
    let table = place_msix_table(&exact, &bars).unwrap();
    assert_eq!(table.bar_index(), BUS_ZERO);
    assert_eq!(table.bar_base(), u64::from(BAR_VALUE_4K_BASE));
    assert_eq!(table.table_base(), u64::from(BAR_VALUE_4K_BASE));
    assert_eq!(table.entry_count(), MSIX_ENTRIES_256);

    let beyond = decode_msix_cap(MSIX_CONTROL_SEVEN, MSIX_TABLE_REG_OFFSET_FIT);
    assert_eq!(
        place_msix_table(&beyond, &bars).unwrap_err(),
        PciError::MsixOutsideBar
    );

    let bad_bir = decode_msix_cap(MSIX_CONTROL_SEVEN, u32::from(BIR_ABSENT));
    assert_eq!(
        place_msix_table(&bad_bir, &bars).unwrap_err(),
        PciError::MsixBadBir
    );

    let high = [
        BarProbe::new(BAR64_VALUE_LO_1M, BAR64_READBACK_LO_1M),
        BarProbe::new(BAR64_VALUE_HI_TOP, READBACK_HI_ALL_ONES),
    ];
    let high_bars = decode_bars(&high).unwrap();
    let high_region = high_bars.region(SLOT_ZERO).unwrap();
    assert_eq!(high_region.size(), SIZE_1M);
    let near_top = decode_msix_cap(MSIX_CONTROL_SEVEN, MSIX_TABLE_REG_OFFSET_NEAR_TOP);
    assert_eq!(
        place_msix_table(&near_top, &high_bars).unwrap_err(),
        PciError::MsixOutsideBar
    );

    assert!(civ_pci::msix::msix_table_fits(
        u64::from(BAR_VALUE_4K_BASE),
        SIZE_4K,
        0,
        SIZE_4K
    ));
    assert!(!civ_pci::msix::msix_table_fits(
        u64::from(BAR_VALUE_4K_BASE),
        SIZE_4K,
        OFFSET_HEADER as u64,
        SIZE_4K
    ));
    assert!(!civ_pci::msix::msix_table_fits(
        u64::from(BAR_VALUE_4K_BASE),
        SIZE_4K,
        SIZE_4K,
        SIZE_16B
    ));
    assert!(!civ_pci::msix::msix_table_fits(
        u64::MAX - SIZE_4K,
        SIZE_16M,
        u64::MAX,
        SIZE_16B
    ));
}
