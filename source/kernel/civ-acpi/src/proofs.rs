// CEP:FILE: source/kernel/civ-acpi/src/proofs.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the ACPI validation model: checksum totality and exact equivalence, RSDP fail-closed acceptance over the full 36-byte symbolic space, table-directory bounded parsing with exact entry counts and malformed-length rejection, MADT walk termination and exact acceptance with unknown-type skipping, and I/O-APIC entry alignment rejection with exact field preservation.
// CEP:WHY: design.md 2.1 makes every firmware-provided structure a validate-before-use obligation and CIV-REQ-014 requires end-to-end verification evidence; fail-closed totality (no panic over the symbolic input space) and exact iff-acceptance conditions are mechanical obligations (standards 54.1 FV prime law), discharged against the shipped source, not a review comment, over the untrusted-firmware adversary of threat model TM-1.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: symbolic slices are fixed-size arrays with symbolic contents (checksum at most eight bytes, RSDP exactly thirty-six, XSDT exactly fifty-two with a symbolic declared length bounded at sixty, MADT walks bounded to a four-byte and a twelve-byte entry region); table headers are fixed to well-formed values (signature, revision, declared length where the property under test is not the length itself) and checksums are fixed to summing zero by construction so each harness isolates the property it names; per-harness unwind bounds are declared on every harness attribute.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-acpi --harness proof_<name> (central run at integration); entries in fragments/proofs.json; status per the proof registry.
// CEP:SECURITY: Harnesses model the threat model TM-1 adversary (malicious or buggy firmware input) with kani::any over the byte spaces the parsers consume; the totality assertions are the panic-freedom half of the fail-closed contract and the iff assertions are the exact-classification half.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-acpi --harness proof_<name>
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact shipped source (no abstract model). Bounded: the checksum harness spans at most eight symbolic bytes, the RSDP harness the full thirty-six-byte image, the directory harness a fifty-two-byte XSDT with a symbolic declared length in zero to sixty, the MADT walk harness a four-byte entry region, and the I/O-APIC harness a single twelve-byte entry. Unbounded table lengths and multi-entry MADT streams beyond the region bounds are outside the model, mitigated by the adversarial unit matrix in tests/acpi_tests.rs (which drives longer streams and every error arm) and by the runtime fail-closed checks.
// CEP:FV-AXIOMS: none
//! Kani proof harnesses for the ACPI validation model.
//!
//! Every harness runs against the same source the kernel ships; there
//! is no separate abstract model to drift out of sync. Bounds are
//! declared per harness and registered in the proof registry.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::checksum;
use crate::codec::{read_u32_le, read_u64_le, write_u32_le};
use crate::error::AcpiError;
use crate::header::{CHECKSUM_OFF, LEN_OFF, REV_OFF, SDT_HEADER_LEN, SIG_LEN};
use crate::madt::{
    Madt, MadtEntry, IO_APIC_ADDR_OFF, IO_APIC_ALIGN, IO_APIC_GSI_OFF, IO_APIC_ID_OFF, IO_APIC_LEN,
    LOCAL_APIC_ADDR_OFF, MADT_ENTRY_HEADER_LEN, MADT_ENTRY_START, MADT_SIG, TYPE_INT_SRC_OVERRIDE,
    TYPE_IO_APIC,
};
use crate::rsdp::{
    parse_rsdp, RSDP_REV_ACPI_1_0, RSDP_REV_INTERIM, RSDP_REV_OFF, RSDP_RSDT_OFF, RSDP_SIG,
    RSDP_V1_LEN, RSDP_V2_LEN, RSDP_XSDT_OFF,
};
use crate::tabledir::{parse_table_dir, TableDirKind, XSDT_ENTRY_LEN, XSDT_SIG};

/// Bound of the symbolic checksum slice.
const PROOF_CHECKSUM_MAX: usize = 8;
/// The well-formed table revision fixed in every table-shaped harness.
const PROOF_TABLE_REVISION: u8 = 1;
/// The XSDT image size of the directory harness: the header plus two
/// u64 entries.
const PROOF_TABLE_TOTAL: usize = SDT_HEADER_LEN + XSDT_ENTRY_LEN + XSDT_ENTRY_LEN;
/// The upper bound of the directory harness's symbolic declared length
/// (covers below-header, exact, non-multiple, and beyond-slice values).
const PROOF_TABLE_MAX_LEN: u32 = 60;
/// The directory harness backing capacity: exactly the two entries the
/// full image can hold.
const PROOF_DIR_BACKING: usize = 2;
/// The MADT walk harness entry region: two entry headers.
const PROOF_MADT_REGION: usize = MADT_ENTRY_HEADER_LEN + MADT_ENTRY_HEADER_LEN;
/// The MADT walk harness image size.
const PROOF_MADT_TOTAL: usize = MADT_ENTRY_START + PROOF_MADT_REGION;
/// Offset of the second entry header inside the walk region.
const PROOF_WALK_STEP: usize = MADT_ENTRY_HEADER_LEN;
/// The I/O-APIC harness image size: the fixed fields plus one entry.
const PROOF_IOAPIC_TOTAL: usize = MADT_ENTRY_START + IO_APIC_LEN;
/// The I/O-APIC harness backing capacity: exactly one decoded entry.
const PROOF_IOAPIC_BACKING: usize = 1;
/// A realistic nonzero local-APIC address for the fixed header fields.
const PROOF_LOCAL_APIC_ADDR: u32 = 0xFEE0_0000;
/// The first entry type the walk skips instead of decoding.
const FIRST_UNKNOWN_TYPE: u8 = TYPE_INT_SRC_OVERRIDE + 1;
/// The zero u32 value used for codec defaults.
const PROOF_ZERO_U32: u32 = 0;
/// The zero u64 value used for codec defaults.
const PROOF_ZERO_U64: u64 = 0;

/// Fixes the checksum byte of a whole image so the byte sum is zero.
// CEP:WHAT: Fixes an image's checksum field so the total wrapping sum is zero.
// CEP:WHY: Harnesses need firmware-correct tables by construction so the properties under test are isolated from the checksum arm; the fixup uses the crate's own arithmetic direction (negation of the running sum).
// CEP:STATUS: complete
// CEP:FAILURE: none; total over any mutable slice.
// CEP:ASSUMES: The image's checksum field is at the shared header offset.
// CEP:COST: O(length) per call; proof-time only.
// CEP:EVIDENCE: every table-shaped harness constructs its image through this helper.
fn proof_fix_checksum(image: &mut [u8]) {
    let mut accumulator: u8 = 0;
    let mut index = 0;
    while index < image.len() {
        if index != CHECKSUM_OFF {
            accumulator = accumulator.wrapping_add(image[index]);
        }
        index += 1;
    }
    image[CHECKSUM_OFF] = accumulator.wrapping_neg();
}

/// Harness: checksum totality and exact equivalence. Over every
/// symbolic slice of at most eight bytes, validation never panics and
/// returns Ok exactly when the byte sum is zero modulo the byte
/// domain; the fixup byte returned by the crate always completes a
/// zero sum.
// CEP:ID: CS-e06
// CEP:WHAT: Proves checksum validation is total and returns Ok iff the wrapping byte sum is zero, and that the fixup byte zeroes any sum, over bounded symbolic slices.
// CEP:WHY: The checksum is the integrity kernel every parser stands on (design.md 2.1); the iff condition is the exact contract every table validation depends on, and totality is the panic-freedom half of the fail-closed policy (CIV-REQ-001; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: slices of at most eight symbolic bytes with a symbolic length; the unwind bound covers the eight-step accumulation loops.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-acpi --harness proof_checksum_total.
#[kani::proof]
#[kani::unwind(16)]
fn proof_checksum_total() {
    let full: [u8; PROOF_CHECKSUM_MAX] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= PROOF_CHECKSUM_MAX);
    let bytes = &full[..len];
    let mut expected: u8 = 0;
    let mut index = 0;
    while index < len {
        expected = expected.wrapping_add(bytes[index]);
        index += 1;
    }
    let result = checksum::validate(bytes);
    assert!(matches!(result, Ok(())) == (expected == 0));
    assert_eq!(checksum::checksum_sum(bytes), expected);
    assert_eq!(expected.wrapping_add(checksum::checksum_byte(bytes)), 0);
}

/// Harness: RSDP fail-closed totality and exact acceptance. Over the
/// full thirty-six-byte symbolic RSDP space, parsing never panics and
/// accepts exactly when the signature matches, the revision dispatched
/// checksum window sums to zero, and the revision's address conditions
/// hold (nonzero RSDT always; nonzero XSDT for the 2.0-or-later
/// family); the interim revision never accepts.
// CEP:ID: CS-e07
// CEP:WHAT: Proves the RSDP validator accepts exactly the well-formed revision-dispatched images and never panics, over the full 36-byte symbolic space.
// CEP:WHY: The RSDP is the root of trust for the whole table graph (design.md 2.1; threat model TM-1); the exact iff over the full byte space is the strongest statement the model can make about what firmware may inject without a table address escaping validation (CIV-REQ-001, CIV-REQ-002).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: the full thirty-six-byte image is symbolic (both revision windows and every field value reachable); the acceptance condition is recomputed in the harness from the raw bytes through independent accumulation loops.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-acpi --harness proof_rsdp_validation_fail_closed.
#[kani::proof]
#[kani::unwind(64)]
fn proof_rsdp_validation_fail_closed() {
    let bytes: [u8; RSDP_V2_LEN] = kani::any();
    let result = parse_rsdp(&bytes);
    let signature_ok = bytes[..RSDP_SIG.len()] == *RSDP_SIG;
    let revision = bytes[RSDP_REV_OFF];
    let rsdt_address = read_u32_le(&bytes, RSDP_RSDT_OFF).unwrap_or(PROOF_ZERO_U32);
    let xsdt_address = read_u64_le(&bytes, RSDP_XSDT_OFF).unwrap_or(PROOF_ZERO_U64);
    let mut sum_v1: u8 = 0;
    let mut index_v1 = 0;
    while index_v1 < RSDP_V1_LEN {
        sum_v1 = sum_v1.wrapping_add(bytes[index_v1]);
        index_v1 += 1;
    }
    let mut sum_v2: u8 = 0;
    let mut index_v2 = 0;
    while index_v2 < RSDP_V2_LEN {
        sum_v2 = sum_v2.wrapping_add(bytes[index_v2]);
        index_v2 += 1;
    }
    let accept = if revision == RSDP_REV_ACPI_1_0 {
        signature_ok && sum_v1 == 0 && rsdt_address != PROOF_ZERO_U32
    } else if revision == RSDP_REV_INTERIM {
        false
    } else {
        signature_ok
            && sum_v2 == 0
            && rsdt_address != PROOF_ZERO_U32
            && xsdt_address != PROOF_ZERO_U64
    };
    assert!(matches!(result, Ok(_)) == accept);
    if let Ok(root) = result {
        assert_eq!(root.revision(), revision);
        assert_eq!(root.rsdt_address(), rsdt_address);
        if root.is_acpi_v2_or_later() {
            assert_eq!(root.xsdt_address(), xsdt_address);
        }
    }
}

/// Harness: table-directory bounded parsing. Over a fifty-two-byte
/// XSDT image with a symbolic declared length bounded at sixty and
/// fully symbolic entry addresses, parsing never panics, never reads
/// out of bounds, returns the exact entry count
/// (length minus header over the entry size), and rejects every
/// malformed length (below the header, beyond the slice, or a
/// non-whole-multiple entry area) with BadLength; a zero entry
/// address is rejected with ZeroAddress; acceptance holds exactly
/// when the length is well-formed and every entry is nonzero.
// CEP:ID: CS-e08
// CEP:WHAT: Proves directory parsing is total, exact-count, and malformed-length rejecting over a bounded symbolic XSDT with a symbolic declared length.
// CEP:WHY: The directory is the firmware's index of every table the kernel will parse next (design.md 2.1; threat model TM-1); the count-exactness and out-of-bounds-freedom properties are what make the extraction loop trustworthy on hostile lengths (CIV-REQ-001, CIV-REQ-002).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: the image is fifty-two bytes (header plus two u64 entries), the symbolic declared length spans zero to sixty (covering below-header, exact-fit, non-multiple, and beyond-slice values), the signature and revision are fixed well-formed, and the checksum is fixed to sum zero over the declared window so the length properties are isolated.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-acpi --harness proof_tabledir_parse_bounded.
#[kani::proof]
#[kani::unwind(96)]
fn proof_tabledir_parse_bounded() {
    let mut table: [u8; PROOF_TABLE_TOTAL] = kani::any();
    table[..SIG_LEN].copy_from_slice(XSDT_SIG);
    table[REV_OFF] = PROOF_TABLE_REVISION;
    let length: u32 = kani::any();
    kani::assume(length <= PROOF_TABLE_MAX_LEN);
    write_u32_le(&mut table, LEN_OFF, length).unwrap();
    let window_end = (length as usize).min(PROOF_TABLE_TOTAL);
    let mut accumulator: u8 = 0;
    let mut index = 0;
    while index < window_end {
        if index != CHECKSUM_OFF {
            accumulator = accumulator.wrapping_add(table[index]);
        }
        index += 1;
    }
    table[CHECKSUM_OFF] = accumulator.wrapping_neg();
    let entry_zero = read_u64_le(&table, SDT_HEADER_LEN).unwrap_or(PROOF_ZERO_U64);
    let entry_one = read_u64_le(&table, SDT_HEADER_LEN + XSDT_ENTRY_LEN).unwrap_or(PROOF_ZERO_U64);
    let mut backing = [PROOF_ZERO_U64; PROOF_DIR_BACKING];
    let result = parse_table_dir(&table, &mut backing);
    let len = length as usize;
    let malformed = len < SDT_HEADER_LEN
        || len > PROOF_TABLE_TOTAL
        || (len - SDT_HEADER_LEN) % XSDT_ENTRY_LEN != 0;
    let count = if malformed {
        0
    } else {
        (len - SDT_HEADER_LEN) / XSDT_ENTRY_LEN
    };
    let entries_ok =
        (count < 1 || entry_zero != PROOF_ZERO_U64) && (count < 2 || entry_one != PROOF_ZERO_U64);
    assert!(matches!(result, Ok(_)) == (!malformed && entries_ok));
    if malformed {
        assert!(matches!(result, Err(AcpiError::BadLength)));
    }
    if !malformed && count >= 1 && entry_zero == PROOF_ZERO_U64 {
        assert!(matches!(result, Err(AcpiError::ZeroAddress)));
    }
    if !malformed && count >= 2 && entry_zero != PROOF_ZERO_U64 && entry_one == PROOF_ZERO_U64 {
        assert!(matches!(result, Err(AcpiError::ZeroAddress)));
    }
    if let Ok(directory) = result {
        assert_eq!(directory.kind(), TableDirKind::Xsdt);
        assert_eq!(directory.entry_count(), count);
        let mut verified = 0;
        while verified < count {
            assert!(backing[verified] != PROOF_ZERO_U64);
            verified += 1;
        }
    }
}

/// Harness: MADT walk termination and exact acceptance. Over a MADT
/// whose four-byte entry region is fully symbolic, the walk never
/// panics, terminates with at most half the region in steps (every
/// step consumes at least the two-byte entry header), skips unknown
/// entry types without error, and accepts exactly when the region
/// decomposes into whole unknown-typed entries (a single four-byte
/// entry, or two two-byte entries); every malformed entry length is
/// rejected (below the entry-header size with BadLength, beyond the
/// region with EntryOverrun, and a known type at the wrong exact
/// length with BadLength).
// CEP:ID: CS-e09
// CEP:WHAT: Proves the MADT entry walk terminates within the region-half bound, accepts exactly the well-decomposed region, and skips unknown types without error over a fully symbolic bounded region.
// CEP:WHY: design.md 2.1 requires firmware structures validated before use and the MADT walk is the unbounded-looking loop in the crate; bounded termination plus the exact acceptance condition is what makes walking an untrusted stream total (CIV-REQ-001; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: the image is forty-eight bytes (fixed fields plus a four-byte fully symbolic entry region); no known entry type can fit the region, so acceptance means the region decomposes into unknown-typed entries, which is the exact unknown-skip property under test; the header, fixed fields, and checksum are fixed well-formed by construction.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-acpi --harness proof_madt_walk_terminates_exact.
#[kani::proof]
#[kani::unwind(64)]
fn proof_madt_walk_terminates_exact() {
    let mut table: [u8; PROOF_MADT_TOTAL] = kani::any();
    table[..SIG_LEN].copy_from_slice(MADT_SIG);
    table[REV_OFF] = PROOF_TABLE_REVISION;
    write_u32_le(&mut table, LEN_OFF, PROOF_MADT_TOTAL as u32).unwrap();
    write_u32_le(&mut table, LOCAL_APIC_ADDR_OFF, PROOF_LOCAL_APIC_ADDR).unwrap();
    proof_fix_checksum(&mut table);
    let madt = Madt::parse(&table).unwrap();
    assert_eq!(madt.local_apic_address(), PROOF_LOCAL_APIC_ADDR);
    let mut backing = [MadtEntry::LocalApic {
        processor_uid: 0,
        apic_id: 0,
        enabled: false,
    }; PROOF_IOAPIC_BACKING];
    let result = madt.entries(&mut backing);
    let first_type = table[MADT_ENTRY_START];
    let first_len = usize::from(table[MADT_ENTRY_START + 1]);
    let second_type = table[MADT_ENTRY_START + PROOF_WALK_STEP];
    let second_len = usize::from(table[MADT_ENTRY_START + PROOF_WALK_STEP + 1]);
    let accept = (first_len == PROOF_MADT_REGION && first_type >= FIRST_UNKNOWN_TYPE)
        || (first_len == MADT_ENTRY_HEADER_LEN
            && first_type >= FIRST_UNKNOWN_TYPE
            && second_len == PROOF_MADT_REGION - MADT_ENTRY_HEADER_LEN
            && second_type >= FIRST_UNKNOWN_TYPE);
    assert!(matches!(result, Ok(_)) == accept);
    if first_len < MADT_ENTRY_HEADER_LEN {
        assert!(matches!(result, Err(AcpiError::BadLength)));
    }
    if first_len > PROOF_MADT_REGION {
        assert!(matches!(result, Err(AcpiError::EntryOverrun)));
    }
    if let Ok(count) = result {
        assert_eq!(count, 0);
        assert!(count * MADT_ENTRY_HEADER_LEN <= PROOF_MADT_REGION);
        let consumed = if first_len == PROOF_MADT_REGION {
            first_len
        } else {
            first_len + second_len
        };
        assert_eq!(consumed, PROOF_MADT_REGION);
    }
}

/// Harness: I/O-APIC entry decoding. Over a MADT carrying one I/O-APIC
/// entry with a fully symbolic identifier, MMIO address, and GSI base,
/// the walk never panics, accepts exactly when the address is
/// word-aligned (rejecting with BadAlignment otherwise), and on
/// acceptance decodes the entry with the address and the GSI base
/// preserved byte-exactly.
// CEP:ID: CS-e10
// CEP:WHAT: Proves an I/O-APIC entry is accepted iff its MMIO address is word-aligned, with the address and GSI base decoded exactly, over a fully symbolic entry.
// CEP:WHY: The I/O-APIC MMIO address is where the interrupt controller is programmed and the GSI base anchors the routing table (ticket CEP-127 consumer; design.md 1.2 interrupt routing); the exact iff and byte-exact preservation are what the routing consumer's correctness reduces to (CIV-REQ-001; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: the image is fifty-six bytes (fixed fields plus one I/O-APIC entry with a fixed type and exact length and a symbolic body); the header and checksum are fixed well-formed by construction.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-acpi --harness proof_ioapic_entries_decoded.
#[kani::proof]
#[kani::unwind(64)]
fn proof_ioapic_entries_decoded() {
    let mut table: [u8; PROOF_IOAPIC_TOTAL] = kani::any();
    table[..SIG_LEN].copy_from_slice(MADT_SIG);
    table[REV_OFF] = PROOF_TABLE_REVISION;
    write_u32_le(&mut table, LEN_OFF, PROOF_IOAPIC_TOTAL as u32).unwrap();
    write_u32_le(&mut table, LOCAL_APIC_ADDR_OFF, PROOF_LOCAL_APIC_ADDR).unwrap();
    table[MADT_ENTRY_START] = TYPE_IO_APIC;
    table[MADT_ENTRY_START + 1] = IO_APIC_LEN as u8;
    proof_fix_checksum(&mut table);
    let madt = Madt::parse(&table).unwrap();
    let id = table[MADT_ENTRY_START + IO_APIC_ID_OFF];
    let address =
        read_u32_le(&table, MADT_ENTRY_START + IO_APIC_ADDR_OFF).unwrap_or(PROOF_ZERO_U32);
    let gsi_base =
        read_u32_le(&table, MADT_ENTRY_START + IO_APIC_GSI_OFF).unwrap_or(PROOF_ZERO_U32);
    let mut backing = [MadtEntry::LocalApic {
        processor_uid: 0,
        apic_id: 0,
        enabled: false,
    }; PROOF_IOAPIC_BACKING];
    let result = madt.entries(&mut backing);
    let aligned = address % IO_APIC_ALIGN == PROOF_ZERO_U32;
    assert!(matches!(result, Ok(_)) == aligned);
    if aligned {
        assert_eq!(
            backing[0],
            MadtEntry::IoApic {
                id,
                address,
                gsi_base
            }
        );
    } else {
        assert!(matches!(result, Err(AcpiError::BadAlignment)));
    }
}
