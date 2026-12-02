// CEP:FILE: source/kernel/civ-pci/tests/pci_bar_tests.rs
// CEP:WHAT: Adversarial test matrix for the BAR decode and sizing model: zero and non-power-of-two read-back rejections at every kind with exact accepted sizes (including the 64-bit 4 GB and 1 MB decodes), misaligned, beyond-decode, and window-overflow rejections with aligned and prefetchable accepts, and the slot-list pairing with the slot bound, the truncated-pair rejection, and the strict zero-answer policy.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 1.2 PCI resource allocator and 5.3 untrusted-input rules make exact, aligned, representable windows the properties the allocator must see pinned before it trusts a decode (CIV-REQ-009; threat model TM-1 forged read-backs).
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation (the FakeConfig register map where used) and unwrap/expect on precondition-checked results, none in the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-pci output.
// CEP:SECURITY: Scenarios model adversarial devices (TM-1: garbage read-backs, misaligned bases, truncated 64-bit pairs, zero answers).
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-pci bar size decode, window decode, and slot-list pairing
// CEP:TEST-QUOTA: 10 scenarios per change across the five-file matrix (tests/pci_tests.rs, tests/pci_bar_tests.rs, tests/pci_bridge_tests.rs, tests/pci_msix_tests.rs, tests/pci_registry_tests.rs; split for the CC file-size bound); Kani bounded proofs per proofs.rs (5 harnesses)
// CEP:TEST-DISTRIBUTION: 9 worst-case/adversarial (90%), 1 middle (10%) across the five-file matrix; happy paths are embedded in the scan scenario (pci_tests.rs) and in the pairing, walk, placement, and match scenarios of the sibling files
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-pci output
//! Adversarial tests for the PCI BAR decode and sizing model.

use civ_pci::bar::{
    bar_kind, bar_size, decode_bar, decode_bars, BarKind, BarProbe, BAR_MEM_BASE_MASK,
};
use civ_pci::PciError;

const READBACK_ZERO: u32 = 0x0000_0000;
const READBACK_LOW_FLAG_BITS: u32 = 0x0000_000F;
const READBACK_GARBAGE: u32 = 0x1234_5678;
const READBACK_4K: u32 = 0xFFFF_F000;
const READBACK_16B: u32 = 0xFFFF_FFF0;
const READBACK_IO_16B: u32 = 0xFFFF_FFF0;
const READBACK_IO_4B: u32 = 0xFFFF_FFFC;
const READBACK_HI_ALL_ONES: u32 = 0xFFFF_FFFF;
const READBACK_HI_4G: u32 = 0x0000_0000;
const READBACK_HI_1M: u32 = 0xFFF0_0000;
const SIZE_4K: u64 = 0x1000;
const SIZE_16B: u64 = 0x10;
const SIZE_4B: u64 = 0x4;
const SIZE_1M: u64 = 0x10_0000;
const SIZE_4G: u64 = 0x1_0000_0000;
const BAR_VALUE_4K_BASE: u32 = 0x2000;
const BAR_VALUE_MISALIGNED: u32 = 0x1234_5670;
const READBACK_MISALIGNED: u32 = 0xFFFF_F000;
const BAR_VALUE_1G_BASE: u32 = 0x4000_0000;
const READBACK_1G: u32 = 0xC000_0000;
const SIZE_1G: u64 = 0x4000_0000;
const BAR_VALUE_BEYOND_4G: u32 = 0xC000_0000;
const READBACK_2G: u32 = 0x8000_0000;
const BAR64_VALUE_HI_TOP: u32 = 0xFFFF_FFFF;
const BAR64_VALUE_LO_1M: u32 = 0xFFE0_0000;
const BAR64_VALUE_LO_TOP: u32 = 0xFFF0_0000;
const BAR64_READBACK_LO_1M: u32 = 0xFFF0_0000;
const BAR64_READBACK_LO_TOP: u32 = 0xFFF0_0000;
const PREFETCH_BIT_VALUE: u32 = 0x2000_0008;
const PREFETCH_BASE_EXPECTED: u32 = PREFETCH_BIT_VALUE & BAR_MEM_BASE_MASK;
const BAR_TYPE_64BIT_WORD: u32 = 0x0000_0004;
const UPPER_DWORD_ZERO: u32 = 0x0000_0000;
const SLOT_ZERO: usize = 0;
const SLOT_ONE: usize = 1;
const SLOT_TWO: usize = 2;
const SLOT_SEVEN: usize = 7;

#[test]
// CEP:ID: CS-d90
// CEP:WHAT: Rejects zero and non-power-of-two BAR read-backs at every kind (I/O, 32-bit, 64-bit) and accepts the exact power-of-two sizes including the 64-bit 4 GB and 1 MB decodes.
// CEP:WHY: design.md 1.2 resource allocation trusts only exact sizes; a forged read-back must land in the typed rejections, never a bogus accepted size (TM-1; CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-pci test_bar_size_rejects_zero_and_non_power_two.
fn test_bar_size_rejects_zero_and_non_power_two() {
    assert_eq!(
        bar_size(BarKind::Io, READBACK_ZERO, UPPER_DWORD_ZERO).unwrap_err(),
        PciError::BarSizeZero
    );
    assert_eq!(
        bar_size(BarKind::Memory32, READBACK_LOW_FLAG_BITS, UPPER_DWORD_ZERO).unwrap_err(),
        PciError::BarSizeZero
    );
    assert_eq!(
        bar_size(BarKind::Memory64, READBACK_ZERO, READBACK_ZERO).unwrap_err(),
        PciError::BarSizeZero
    );
    assert_eq!(
        bar_size(BarKind::Memory32, READBACK_GARBAGE, UPPER_DWORD_ZERO).unwrap_err(),
        PciError::BarNotPowerOfTwo
    );
    assert_eq!(
        bar_size(BarKind::Memory64, READBACK_GARBAGE, READBACK_HI_ALL_ONES).unwrap_err(),
        PciError::BarNotPowerOfTwo
    );
    assert_eq!(
        bar_size(BarKind::Io, READBACK_GARBAGE, UPPER_DWORD_ZERO).unwrap_err(),
        PciError::BarNotPowerOfTwo
    );

    assert_eq!(
        bar_size(BarKind::Io, READBACK_IO_16B, UPPER_DWORD_ZERO).unwrap(),
        SIZE_16B
    );
    assert_eq!(
        bar_size(BarKind::Io, READBACK_IO_4B, UPPER_DWORD_ZERO).unwrap(),
        SIZE_4B
    );
    assert_eq!(
        bar_size(BarKind::Memory32, READBACK_4K, UPPER_DWORD_ZERO).unwrap(),
        SIZE_4K
    );
    assert_eq!(
        bar_size(BarKind::Memory32, READBACK_16B, UPPER_DWORD_ZERO).unwrap(),
        SIZE_16B
    );
    assert_eq!(
        bar_size(BarKind::Memory64, READBACK_4K, READBACK_HI_ALL_ONES).unwrap(),
        SIZE_4K
    );
    assert_eq!(
        bar_size(BarKind::Memory64, READBACK_HI_4G, READBACK_HI_ALL_ONES).unwrap(),
        SIZE_4G
    );
    assert_eq!(
        bar_size(BarKind::Memory64, READBACK_HI_1M, READBACK_HI_ALL_ONES).unwrap(),
        SIZE_1M
    );
    assert_eq!(bar_kind(BAR_TYPE_64BIT_WORD), BarKind::Memory64);
    assert_eq!(bar_kind(READBACK_ZERO), BarKind::Memory32);
    assert_eq!(bar_kind(0x0000_0001), BarKind::Io);
}

#[test]
// CEP:ID: CS-d91
// CEP:WHAT: Rejects misaligned BAR bases, 32-bit windows beyond the 4-GB decode space, and 64-bit windows whose end is unrepresentable, while accepting aligned 32-bit and 64-bit windows with the prefetchable flag decoded.
// CEP:WHY: design.md 1.2 resource allocation and design.md 5.3 untrusted-input rules require every window exact and representable before the allocator trusts it (TM-1; CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-pci test_bar_decode_rejects_misaligned_truncated_and_overflow.
fn test_bar_decode_rejects_misaligned_truncated_and_overflow() {
    assert_eq!(
        decode_bar(
            BarKind::Memory32,
            BAR_VALUE_MISALIGNED,
            UPPER_DWORD_ZERO,
            READBACK_MISALIGNED,
            UPPER_DWORD_ZERO
        )
        .unwrap_err(),
        PciError::MisalignedBar
    );
    assert_eq!(
        decode_bar(
            BarKind::Memory32,
            BAR_VALUE_BEYOND_4G,
            UPPER_DWORD_ZERO,
            READBACK_2G,
            UPPER_DWORD_ZERO
        )
        .unwrap_err(),
        PciError::Bar32BeyondDecode
    );
    assert_eq!(
        decode_bar(
            BarKind::Memory64,
            BAR64_VALUE_LO_TOP,
            BAR64_VALUE_HI_TOP,
            BAR64_READBACK_LO_TOP,
            READBACK_HI_ALL_ONES
        )
        .unwrap_err(),
        PciError::BarWindowOverflow
    );

    let memory32 = decode_bar(
        BarKind::Memory32,
        BAR_VALUE_1G_BASE,
        UPPER_DWORD_ZERO,
        READBACK_1G,
        UPPER_DWORD_ZERO,
    )
    .unwrap();
    assert_eq!(memory32.base(), u64::from(BAR_VALUE_1G_BASE));
    assert_eq!(memory32.size(), SIZE_1G);
    assert_eq!(memory32.end(), Some(u64::from(BAR_VALUE_1G_BASE) + SIZE_1G));
    assert!(!memory32.prefetchable());

    let memory64 = decode_bar(
        BarKind::Memory64,
        BAR64_VALUE_LO_1M,
        BAR64_VALUE_HI_TOP,
        BAR64_READBACK_LO_1M,
        READBACK_HI_ALL_ONES,
    )
    .unwrap();
    assert_eq!(memory64.size(), SIZE_1M);
    assert_eq!(memory64.end(), Some(memory64.base() + SIZE_1M));

    let prefetchable = decode_bar(
        BarKind::Memory32,
        PREFETCH_BIT_VALUE,
        UPPER_DWORD_ZERO,
        READBACK_4K,
        UPPER_DWORD_ZERO,
    )
    .unwrap();
    assert!(prefetchable.prefetchable());
    assert_eq!(prefetchable.base(), u64::from(PREFETCH_BASE_EXPECTED));

    let io = decode_bar(
        BarKind::Io,
        0x0000_0000,
        UPPER_DWORD_ZERO,
        READBACK_IO_16B,
        UPPER_DWORD_ZERO,
    )
    .unwrap();
    assert_eq!(io.kind(), BarKind::Io);
    assert_eq!(io.size(), SIZE_16B);
    assert!(!io.prefetchable());
}

#[test]
// CEP:ID: CS-d92
// CEP:WHAT: Pairs a 64-bit BAR across slots (the upper slot holds no region), decodes a second 32-bit BAR, rejects an over-long slot list, a 64-bit BAR at the last slot, and a zero read-back inside a list.
// CEP:WHY: design.md 1.2 PCI enumeration hands the allocator one decoded BAR set per function; the pairing rule and the strict zero-read-back policy must both be pinned (TM-1; CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-pci test_bar_list_pairing_and_slot_limit.
fn test_bar_list_pairing_and_slot_limit() {
    let probes = [
        BarProbe::new(BAR_TYPE_64BIT_WORD, READBACK_HI_4G),
        BarProbe::new(UPPER_DWORD_ZERO, READBACK_HI_ALL_ONES),
        BarProbe::new(BAR_VALUE_4K_BASE, READBACK_4K),
    ];
    let bars = decode_bars(&probes).unwrap();
    assert_eq!(bars.count(), SLOT_TWO);
    assert!(!bars.is_empty());
    let region = bars.region(SLOT_ZERO).unwrap();
    assert_eq!(region.kind(), BarKind::Memory64);
    assert_eq!(region.size(), SIZE_4G);
    assert_eq!(bars.region(SLOT_ONE), None);
    let second = bars.region(SLOT_TWO).unwrap();
    assert_eq!(second.size(), SIZE_4K);
    assert_eq!(second.base(), u64::from(BAR_VALUE_4K_BASE));
    assert_eq!(bars.region(SLOT_SEVEN), None);

    let truncated = [BarProbe::new(BAR_TYPE_64BIT_WORD, READBACK_HI_4G)];
    assert_eq!(
        decode_bars(&truncated).unwrap_err(),
        PciError::Bar64Truncated
    );
    let last_slot_64bit = [
        BarProbe::new(BAR_VALUE_4K_BASE, READBACK_4K),
        BarProbe::new(BAR_TYPE_64BIT_WORD, READBACK_HI_4G),
    ];
    assert_eq!(
        decode_bars(&last_slot_64bit).unwrap_err(),
        PciError::Bar64Truncated
    );

    let seven = [
        BarProbe::new(BAR_VALUE_4K_BASE, READBACK_4K),
        BarProbe::new(BAR_VALUE_4K_BASE, READBACK_4K),
        BarProbe::new(BAR_VALUE_4K_BASE, READBACK_4K),
        BarProbe::new(BAR_VALUE_4K_BASE, READBACK_4K),
        BarProbe::new(BAR_VALUE_4K_BASE, READBACK_4K),
        BarProbe::new(BAR_VALUE_4K_BASE, READBACK_4K),
        BarProbe::new(BAR_VALUE_4K_BASE, READBACK_4K),
    ];
    assert_eq!(decode_bars(&seven).unwrap_err(), PciError::BadOffset);

    let unimplemented = [BarProbe::new(READBACK_ZERO, READBACK_ZERO)];
    assert_eq!(
        decode_bars(&unimplemented).unwrap_err(),
        PciError::BarSizeZero
    );
}
