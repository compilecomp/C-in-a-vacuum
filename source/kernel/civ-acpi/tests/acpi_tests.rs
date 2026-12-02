// CEP:FILE: source/kernel/civ-acpi/tests/acpi_tests.rs
// CEP:WHAT: Adversarial-dominant test matrix for the ACPI validation model: RSDP acceptance across both revisions and rejection of signature, revision, truncation, checksum, and address defects; XSDT/RSDT exact-count acceptance and rejection of malformed lengths, zero entries, and small backing; MADT decode, unknown-type skipping, and every entry-defect arm; FADT minimal-field validation; and the checksum and codec totality surface.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 2.1 makes every firmware-provided structure a validate-before-use obligation, so every error arm of the taxonomy must be observed before the kernel trusts a single decoded value (threat model TM-1: ACPI tables are untrusted firmware data).
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target with the std prelude; test-only allocation (Vec backing, to_vec, format) stands in for kernel-owned table memory, and none of it is exercised by the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-acpi output.
// CEP:SECURITY: Scenarios model the threat model TM-1 adversary: mutated signatures, hostile declared lengths, corrupted checksums, zero and misaligned addresses, entry overruns, truncated slices, and undersized output backing.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-acpi parse_rsdp, parse_table_dir, Madt, parse_fadt, checksum, codec, AcpiError taxonomy
// CEP:TEST-QUOTA: 10 scenarios per change; Kani bounded proofs per proofs.rs (5 harnesses)
// CEP:TEST-DISTRIBUTION: 9 worst-case/adversarial (90%), 1 middle (10%); happy paths are embedded inside the acceptance scenarios
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-acpi output

//! Adversarial tests for the ACPI validation model.

use civ_acpi::checksum::{checksum_byte, checksum_sum, validate};
use civ_acpi::codec::{
    read_u16_le, read_u32_le, read_u64_le, write_u16_le, write_u32_le, write_u64_le,
};
use civ_acpi::fadt::{
    parse_fadt, FADT_FLAGS_OFF, FADT_MIN_LEN, FADT_SIG, PM1A_EVT_OFF, PM1B_EVT_OFF,
    RESET_REG_SUP_BIT, SCI_INTERRUPT_OFF,
};
use civ_acpi::header::{CHECKSUM_OFF, LEN_OFF, REV_OFF, SDT_HEADER_LEN, SIG_LEN};
use civ_acpi::madt::{
    Madt, MadtEntry, MADT_ENTRY_START, MADT_FIXED_LEN, MADT_FLAGS_OFF, MADT_PCAT_COMPAT_BIT,
    MADT_SIG, TYPE_INT_SRC_OVERRIDE, TYPE_IO_APIC, TYPE_LOCAL_APIC,
};
use civ_acpi::rsdp::{
    parse_rsdp, RSDP_CHECKSUM_OFF, RSDP_EXT_CHECKSUM_OFF, RSDP_REV_ACPI_1_0, RSDP_REV_ACPI_2_0,
    RSDP_REV_INTERIM, RSDP_REV_OFF, RSDP_SIG, RSDP_V1_LEN, RSDP_V2_LEN,
};
use civ_acpi::tabledir::{
    parse_table_dir, TableDirKind, RSDT_ENTRY_LEN, RSDT_SIG, XSDT_ENTRY_LEN, XSDT_SIG,
};
use civ_acpi::AcpiError;
use civ_acpi::{fadt, madt, rsdp};

const TABLE_REVISION: u8 = 1;
const RSDT_ADDR_A: u32 = 0x1F00_0000;
const RSDT_ADDR_B: u32 = 0x1F00_4000;
const XSDT_ADDR_A: u64 = 0x1F00_1000;
const ADDR_A: u64 = 0x1F00_2000;
const ADDR_B: u64 = 0x1F00_3000;
const LOCAL_ADDR: u32 = 0xFEE0_0000;
const IOAPIC_ADDR_A: u32 = 0xFEC0_0000;
const MISALIGNED_ADDR: u32 = 0xFEC0_0002;
const IOAPIC_ID_A: u8 = 8;
const GSI_BASE_A: u32 = 0;
const GSI_BASE_B: u32 = 24;
const SCI_A: u16 = 9;
const PM1A_A: u32 = 0x400;
const PM1B_A: u32 = 0x500;
const ISA_BUS: u8 = 0;
const IRQ_LEGACY: u8 = 9;
const GSI_ISO: u32 = 9;
const ISO_FLAGS: u16 = 0xF;
const ENABLED_FLAGS: u32 = 1;
const DISABLED_FLAGS: u32 = 0;
const UID_A: u8 = 0;
const UID_B: u8 = 3;
const APIC_ID_A: u8 = 2;
const APIC_ID_B: u8 = 5;
const MADT_FLAGS_PCAT: u32 = MADT_PCAT_COMPAT_BIT;
const RESET_FLAGS: u32 = RESET_REG_SUP_BIT;
const TYPE_UNKNOWN: u8 = 5;
const UNKNOWN_LEN: usize = 6;
const DIR_BACKING_TWO: usize = 2;
const DIR_BACKING_ONE: usize = 1;
const DIR_BACKING_FIVE: usize = 5;
const DECODED_FOUR: usize = 4;
const ENTRY_COUNT_TWO: usize = 2;
const ENTRY_COUNT_NONE: usize = 0;
const BAD_LEN_ONE: u8 = 1;
const OVERLONG_ENTRY_LEN: u8 = 20;
const WRONG_TYPE_LEN: u8 = 6;
const ODD_LENGTH: u32 = 40;
const BELOW_HEADER_LENGTH: u32 = 32;
const BEYOND_SLICE_LENGTH: u32 = 60;
const ACPI_ONE_FADT_LEN: u32 = 76;
const TRUNCATED_TO: usize = 30;
const V2_TRUNCATED_TO: usize = 22;
const BYTE_LEN_SIXTEEN: usize = 16;
const U32_SLOT_OFF: usize = 8;
const U16_SLOT_OFF: usize = 12;
const EDGE_OFF: usize = 9;
const SUM_SEED: u8 = 0xAB;
const SUM_MAX: u8 = 0xFF;
const ONE: u8 = 1;
const ZERO_U64: u64 = 0;
const EMPTY_ENTRY: MadtEntry = MadtEntry::LocalApic {
    processor_uid: 0,
    apic_id: 0,
    enabled: false,
};

/// Fixes a structure's checksum byte so the wrapping sum is zero.
// CEP:WHAT: Fixes a table's checksum field at a chosen offset so the sum is zero.
// CEP:WHY: Every valid table in the matrix is built by mutating a checksum-correct table so each rejection isolates exactly one defect; the fixup mirrors the crate's arithmetic direction.
// CEP:STATUS: complete
// CEP:FAILURE: Panics if the slice is shorter than the checksum offset plus one (a test-configuration error, never a code-under-test path).
// CEP:ASSUMES: Host test target; the caller guarantees the window covers the checksum field.
// CEP:COST: O(length) per call; test-side only.
// CEP:EVIDENCE: every valid table in this suite is built through this helper.
fn fix_checksum_at(table: &mut [u8], checksum_off: usize) {
    let mut accumulator: u8 = 0;
    for (index, byte) in table.iter().enumerate() {
        if index != checksum_off {
            accumulator = accumulator.wrapping_add(*byte);
        }
    }
    table[checksum_off] = accumulator.wrapping_neg();
}

/// Rewrites the declared length and re-fixes the checksum window.
// CEP:WHAT: Rewrites a table's declared length with a matching checksum window fix.
// CEP:WHY: Length-defect scenarios must fail for the length reason alone; re-fixing the checksum over the new window removes the checksum arm from the observation.
// CEP:STATUS: complete
// CEP:FAILURE: Skips the fix (leaving the sum as built) when the window cannot cover the checksum field; those declared lengths fail before the checksum arm anyway.
// CEP:ASSUMES: The table already carries a valid shared header.
// CEP:COST: O(length) per call; test-side only.
// CEP:EVIDENCE: the malformed-length scenarios in this suite.
fn set_declared_length(table: &mut [u8], declared: u32) {
    write_u32_le(table, LEN_OFF, declared).expect("field fits");
    let end = (declared as usize).min(table.len());
    if end > CHECKSUM_OFF {
        fix_checksum_at(&mut table[..end], CHECKSUM_OFF);
    }
}

/// Builds a zero-filled SDT-shaped table with signature, declared
/// length, and revision one.
// CEP:WHAT: Builds the shared SDT header over a zeroed body.
// CEP:WHY: Every table family in the matrix starts from one header builder so family scenarios differ only in their bodies.
// CEP:STATUS: complete
// CEP:FAILURE: Panics only on a signature write that cannot fit (a test-configuration error).
// CEP:ASSUMES: Host test target; std Vec backing.
// CEP:COST: O(header plus body) per call; test-side only.
// CEP:EVIDENCE: every SDT-shaped scenario in this suite.
fn sdt_table(signature: &[u8; SIG_LEN], body_len: usize) -> Vec<u8> {
    let mut table = vec![0u8; SDT_HEADER_LEN + body_len];
    table[..SIG_LEN].copy_from_slice(signature);
    let declared = table.len() as u32;
    write_u32_le(&mut table, LEN_OFF, declared).expect("field fits");
    table[REV_OFF] = TABLE_REVISION;
    table
}

/// Builds an XSDT image over a list of u64 entries with a valid
/// checksum.
// CEP:WHAT: Builds a checksum-correct XSDT image from entry addresses.
// CEP:WHY: Directory scenarios need a well-formed baseline to mutate.
// CEP:STATUS: complete
// CEP:FAILURE: Panics only on entry writes that cannot fit (a test-configuration error).
// CEP:ASSUMES: Host test target; std Vec backing.
// CEP:COST: O(header plus entries) per call; test-side only.
// CEP:EVIDENCE: the directory acceptance and rejection scenarios.
fn xsdt_table(entries: &[u64]) -> Vec<u8> {
    let mut table = sdt_table(XSDT_SIG, entries.len() * XSDT_ENTRY_LEN);
    for (index, entry) in entries.iter().enumerate() {
        write_u64_le(&mut table, SDT_HEADER_LEN + index * XSDT_ENTRY_LEN, *entry)
            .expect("the entry field must fit the table");
    }
    fix_checksum_at(&mut table, CHECKSUM_OFF);
    table
}

/// Builds an RSDT image over a list of u32 entries with a valid
/// checksum.
// CEP:WHAT: Builds a checksum-correct RSDT image from entry addresses.
// CEP:WHY: The u32 entry-width arm needs its own baseline so the zero-extension behavior is observed on a well-formed table.
// CEP:STATUS: complete
// CEP:FAILURE: Panics only on entry writes that cannot fit (a test-configuration error).
// CEP:ASSUMES: Host test target; std Vec backing.
// CEP:COST: O(header plus entries) per call; test-side only.
// CEP:EVIDENCE: the directory acceptance scenario.
fn rsdt_table(entries: &[u32]) -> Vec<u8> {
    let mut table = sdt_table(RSDT_SIG, entries.len() * RSDT_ENTRY_LEN);
    for (index, entry) in entries.iter().enumerate() {
        write_u32_le(&mut table, SDT_HEADER_LEN + index * RSDT_ENTRY_LEN, *entry)
            .expect("the entry field must fit the table");
    }
    fix_checksum_at(&mut table, CHECKSUM_OFF);
    table
}

/// Builds a 2.0-or-later RSDP image with a valid extended checksum.
// CEP:WHAT: Builds a checksum-correct RSDP 2.0-or-later image.
// CEP:WHY: RSDP scenarios need a well-formed baseline covering both dispatch arms and the address fields.
// CEP:STATUS: complete
// CEP:FAILURE: Panics only on field writes that cannot fit (a test-configuration error).
// CEP:ASSUMES: Host test target; std Vec backing; the structure length field carries the full image size.
// CEP:COST: O(RSDP_V2_LEN) per call; test-side only.
// CEP:EVIDENCE: the RSDP acceptance and rejection scenarios.
fn rsdp_v2_image(rsdt: u32, xsdt: u64) -> Vec<u8> {
    let mut bytes = vec![0u8; RSDP_V2_LEN];
    bytes[..RSDP_SIG.len()].copy_from_slice(RSDP_SIG);
    bytes[RSDP_REV_OFF] = RSDP_REV_ACPI_2_0;
    write_u32_le(&mut bytes, rsdp::RSDP_RSDT_OFF, rsdt).expect("field fits");
    write_u32_le(&mut bytes, rsdp::RSDP_LENGTH_OFF, RSDP_V2_LEN as u32).expect("field fits");
    write_u64_le(&mut bytes, rsdp::RSDP_XSDT_OFF, xsdt).expect("field fits");
    fix_checksum_at(&mut bytes, RSDP_EXT_CHECKSUM_OFF);
    bytes
}

/// Builds an ACPI 1.0 RSDP image with a valid version-one checksum.
// CEP:WHAT: Builds a checksum-correct ACPI 1.0 RSDP image.
// CEP:WHY: The revision-zero dispatch arm needs a form that carries no XSDT field at all.
// CEP:STATUS: complete
// CEP:FAILURE: Panics only on field writes that cannot fit (a test-configuration error).
// CEP:ASSUMES: Host test target; std Vec backing.
// CEP:COST: O(RSDP_V1_LEN) per call; test-side only.
// CEP:EVIDENCE: the RSDP acceptance scenario.
fn rsdp_v1_image(rsdt: u32) -> Vec<u8> {
    let mut bytes = vec![0u8; RSDP_V1_LEN];
    bytes[..RSDP_SIG.len()].copy_from_slice(RSDP_SIG);
    bytes[RSDP_REV_OFF] = RSDP_REV_ACPI_1_0;
    write_u32_le(&mut bytes, rsdp::RSDP_RSDT_OFF, rsdt).expect("field fits");
    fix_checksum_at(&mut bytes, RSDP_CHECKSUM_OFF);
    bytes
}

/// Builds a checksum-correct MADT image from fixed fields and entries.
// CEP:WHAT: Builds a checksum-correct MADT image from fixed fields and packed entries.
// CEP:WHY: Walk scenarios need a well-formed stream baseline whose only variables are the entry bytes under test.
// CEP:STATUS: complete
// CEP:FAILURE: Panics only on entry copies that cannot fit (a test-configuration error).
// CEP:ASSUMES: Host test target; std Vec backing; entries are pre-packed byte slices.
// CEP:COST: O(header plus entry stream) per call; test-side only.
// CEP:EVIDENCE: the MADT decode and rejection scenarios.
fn madt_table(local_addr: u32, flags: u32, entries: &[&[u8]]) -> Vec<u8> {
    let body = entries.iter().map(|entry| entry.len()).sum::<usize>();
    let mut table = sdt_table(MADT_SIG, body + MADT_FIXED_LEN - SDT_HEADER_LEN);
    write_u32_le(&mut table, madt::LOCAL_APIC_ADDR_OFF, local_addr).expect("field fits");
    write_u32_le(&mut table, MADT_FLAGS_OFF, flags).expect("field fits");
    let mut offset = MADT_ENTRY_START;
    for entry in entries {
        table[offset..offset + entry.len()].copy_from_slice(entry);
        offset += entry.len();
    }
    fix_checksum_at(&mut table, CHECKSUM_OFF);
    table
}

/// Builds a Processor Local APIC entry byte image.
// CEP:WHAT: Packs a Processor Local APIC entry image.
// CEP:WHY: The decode scenario needs exact-width entries assembled from field values the assertions can name.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over the argument domain.
// CEP:ASSUMES: Host test target; std Vec backing.
// CEP:COST: O(LOCAL_APIC_LEN) per call; test-side only.
// CEP:EVIDENCE: the MADT decode scenario.
fn local_apic_entry(processor_uid: u8, apic_id: u8, flags: u32) -> Vec<u8> {
    let mut entry = vec![0u8; madt::LOCAL_APIC_LEN];
    entry[0] = TYPE_LOCAL_APIC;
    entry[1] = madt::LOCAL_APIC_LEN as u8;
    entry[madt::LOCAL_APIC_UID_OFF] = processor_uid;
    entry[madt::LOCAL_APIC_ID_OFF] = apic_id;
    write_u32_le(&mut entry, madt::LOCAL_APIC_FLAGS_OFF, flags).expect("field fits");
    entry
}

/// Builds an I/O APIC entry byte image.
// CEP:WHAT: Packs an I/O APIC entry image.
// CEP:WHY: The alignment and GSI-preservation scenarios need exact-width entries assembled from field values the assertions can name.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over the argument domain.
// CEP:ASSUMES: Host test target; std Vec backing.
// CEP:COST: O(IO_APIC_LEN) per call; test-side only.
// CEP:EVIDENCE: the MADT decode and rejection scenarios.
fn io_apic_entry(id: u8, address: u32, gsi_base: u32) -> Vec<u8> {
    let mut entry = vec![0u8; madt::IO_APIC_LEN];
    entry[0] = TYPE_IO_APIC;
    entry[1] = madt::IO_APIC_LEN as u8;
    entry[madt::IO_APIC_ID_OFF] = id;
    write_u32_le(&mut entry, madt::IO_APIC_ADDR_OFF, address).expect("field fits");
    write_u32_le(&mut entry, madt::IO_APIC_GSI_OFF, gsi_base).expect("field fits");
    entry
}

/// Builds an Interrupt Source Override entry byte image.
// CEP:WHAT: Packs an Interrupt Source Override entry image.
// CEP:WHY: The decode scenario needs exact-width entries assembled from field values the assertions can name.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over the argument domain.
// CEP:ASSUMES: Host test target; std Vec backing.
// CEP:COST: O(INT_SRC_OVERRIDE_LEN) per call; test-side only.
// CEP:EVIDENCE: the MADT decode scenario.
fn source_override_entry(bus: u8, source_irq: u8, gsi: u32, flags: u16) -> Vec<u8> {
    let mut entry = vec![0u8; madt::INT_SRC_OVERRIDE_LEN];
    entry[0] = TYPE_INT_SRC_OVERRIDE;
    entry[1] = madt::INT_SRC_OVERRIDE_LEN as u8;
    entry[madt::ISO_BUS_OFF] = bus;
    entry[madt::ISO_SOURCE_OFF] = source_irq;
    write_u32_le(&mut entry, madt::ISO_GSI_OFF, gsi).expect("field fits");
    write_u16_le(&mut entry, madt::ISO_FLAGS_OFF, flags).expect("field fits");
    entry
}

/// Builds a checksum-correct minimal FADT image.
// CEP:WHAT: Builds a checksum-correct minimal FADT image.
// CEP:WHY: FADT scenarios need a well-formed baseline whose only variables are the field values under test.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over the argument domain.
// CEP:ASSUMES: Host test target; std Vec backing; the declared length is exactly FADT_MIN_LEN.
// CEP:COST: O(FADT_MIN_LEN) per call; test-side only.
// CEP:EVIDENCE: the FADT validation scenario.
fn fadt_table(sci: u16, pm1a: u32, pm1b: u32, flags: u32) -> Vec<u8> {
    let mut table = sdt_table(FADT_SIG, FADT_MIN_LEN - SDT_HEADER_LEN);
    write_u16_le(&mut table, SCI_INTERRUPT_OFF, sci).expect("field fits");
    write_u32_le(&mut table, PM1A_EVT_OFF, pm1a).expect("field fits");
    write_u32_le(&mut table, PM1B_EVT_OFF, pm1b).expect("field fits");
    write_u32_le(&mut table, FADT_FLAGS_OFF, flags).expect("field fits");
    fix_checksum_at(&mut table, CHECKSUM_OFF);
    table
}

/// Builds a FADT image that carries the reset register region its
/// flags claim.
// CEP:WHAT: Extends a minimal FADT image to the reset-register field end.
// CEP:WHY: The reset-support consistency arm needs a table whose declared length carries the claimed register, and the invalid claim needs the minimal one.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over the argument domain.
// CEP:ASSUMES: Host test target; std Vec backing; the extension is zero-filled.
// CEP:COST: O(RESET_REG_END) per call; test-side only.
// CEP:EVIDENCE: the FADT validation scenario.
fn fadt_with_reset(sci: u16, pm1a: u32, pm1b: u32, flags: u32) -> Vec<u8> {
    let mut table = fadt_table(sci, pm1a, pm1b, flags);
    table.resize(fadt::RESET_REG_END, 0);
    let declared = table.len() as u32;
    write_u32_le(&mut table, LEN_OFF, declared).expect("field fits");
    fix_checksum_at(&mut table, CHECKSUM_OFF);
    table
}

/// Accepts both RSDP revision forms with their exact decoded fields.
// CEP:ID: CS-d47
// CEP:WHAT: Asserts the happy-path acceptance and field decode of both RSDP revision arms.
// CEP:WHY: The fail-closed matrix is only meaningful against a known-good baseline (standards 61.1); this is the one middle scenario with the acceptance conditions embedded.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run; no state escapes the scenario.
// CEP:ASSUMES: The builder helpers produce checksum-correct images.
// CEP:COST: O(1) per parse; test-side only.
// CEP:EVIDENCE: cargo test -p civ-acpi test_rsdp_accepts_both_revisions.
#[test]
fn test_rsdp_accepts_both_revisions() {
    let v2 = rsdp_v2_image(RSDT_ADDR_A, XSDT_ADDR_A);
    let root = parse_rsdp(&v2).expect("the well-formed image must parse");
    assert_eq!(root.revision(), RSDP_REV_ACPI_2_0);
    assert_eq!(root.rsdt_address(), RSDT_ADDR_A);
    assert_eq!(root.xsdt_address(), XSDT_ADDR_A);
    assert!(root.is_acpi_v2_or_later());
    let v1 = rsdp_v1_image(RSDT_ADDR_A);
    let root_v1 = parse_rsdp(&v1).expect("the version-one image must parse");
    assert_eq!(root_v1.revision(), RSDP_REV_ACPI_1_0);
    assert_eq!(root_v1.rsdt_address(), RSDT_ADDR_A);
    assert_eq!(root_v1.xsdt_address(), 0);
    assert!(!root_v1.is_acpi_v2_or_later());
}

/// Rejects RSDP signature mismatches, the interim revision, and both
/// truncation arms.
// CEP:ID: CS-d48
// CEP:WHAT: Asserts BadSignature, BadRevision, and TruncatedHeader for mutated RSDP images.
// CEP:WHY: The signature and revision dispatch are the first trust gates on the root structure; each defect must classify deterministically (design.md 2.1; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run; no state escapes the scenario.
// CEP:ASSUMES: Mutation order matches the documented validation order (signature, revision, slice length).
// CEP:COST: O(1) per parse; test-side only.
// CEP:EVIDENCE: cargo test -p civ-acpi test_rsdp_rejects_signature_revision_truncation.
#[test]
fn test_rsdp_rejects_signature_revision_truncation() {
    let mut wrong_sig = rsdp_v2_image(RSDT_ADDR_A, XSDT_ADDR_A);
    wrong_sig[0] = b'X';
    assert_eq!(parse_rsdp(&wrong_sig), Err(AcpiError::BadSignature));
    let mut interim = rsdp_v2_image(RSDT_ADDR_A, XSDT_ADDR_A);
    interim[RSDP_REV_OFF] = RSDP_REV_INTERIM;
    assert_eq!(parse_rsdp(&interim), Err(AcpiError::BadRevision));
    let short: Vec<u8> = rsdp_v1_image(RSDT_ADDR_A)[..RSDP_V1_LEN - 1].to_vec();
    assert_eq!(parse_rsdp(&short), Err(AcpiError::TruncatedHeader));
    let v2_short: Vec<u8> = rsdp_v2_image(RSDT_ADDR_A, XSDT_ADDR_A)[..V2_TRUNCATED_TO].to_vec();
    assert_eq!(parse_rsdp(&v2_short), Err(AcpiError::TruncatedHeader));
}

/// Rejects RSDP checksum corruption and every zero-address defect in
/// both revision arms.
// CEP:ID: CS-d49
// CEP:WHAT: Asserts ChecksumFailed, ZeroAddress, and MissingXsdtAddress for mutated RSDP images.
// CEP:WHY: The checksum and address validations are the integrity and redirect defenses on the root structure; each must fire on exactly its defect (design.md 2.1; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run; no state escapes the scenario.
// CEP:ASSUMES: Mutations leave every other field well-formed.
// CEP:COST: O(1) per parse; test-side only.
// CEP:EVIDENCE: cargo test -p civ-acpi test_rsdp_rejects_checksum_and_address_defects.
#[test]
fn test_rsdp_rejects_checksum_and_address_defects() {
    let mut bad_sum = rsdp_v2_image(RSDT_ADDR_A, XSDT_ADDR_A);
    bad_sum[RSDP_EXT_CHECKSUM_OFF] = bad_sum[RSDP_EXT_CHECKSUM_OFF].wrapping_add(ONE);
    assert_eq!(parse_rsdp(&bad_sum), Err(AcpiError::ChecksumFailed));
    let zero_rsdt = rsdp_v2_image(0, XSDT_ADDR_A);
    assert_eq!(parse_rsdp(&zero_rsdt), Err(AcpiError::ZeroAddress));
    let zero_xsdt = rsdp_v2_image(RSDT_ADDR_A, 0);
    assert_eq!(parse_rsdp(&zero_xsdt), Err(AcpiError::MissingXsdtAddress));
    let mut v1_bad = rsdp_v1_image(RSDT_ADDR_A);
    v1_bad[RSDP_CHECKSUM_OFF] = v1_bad[RSDP_CHECKSUM_OFF].wrapping_add(ONE);
    assert_eq!(parse_rsdp(&v1_bad), Err(AcpiError::ChecksumFailed));
    let v1_zero = rsdp_v1_image(0);
    assert_eq!(parse_rsdp(&v1_zero), Err(AcpiError::ZeroAddress));
}

/// Accepts exact directory counts for both forms, zero-extended RSDT
/// entries, and the header-only directory.
// CEP:ID: CS-d50
// CEP:WHAT: Asserts the happy-path count exactness, kind dispatch, and address preservation of both directory forms.
// CEP:WHY: The exact-count contract is what every table-fetch loop downstream indexes by; a wrong count is a silent overread or a dropped table (design.md 1.2; CIV-REQ-001).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run; no state escapes the scenario.
// CEP:ASSUMES: The builder helpers produce checksum-correct images.
// CEP:COST: O(1) per parse; test-side only.
// CEP:EVIDENCE: cargo test -p civ-acpi test_table_dir_accepts_exact_counts.
#[test]
fn test_table_dir_accepts_exact_counts() {
    let table = xsdt_table(&[ADDR_A, ADDR_B]);
    let mut backing = [ZERO_U64; DIR_BACKING_TWO];
    let directory = parse_table_dir(&table, &mut backing).expect("the well-formed XSDT must parse");
    assert_eq!(directory.kind(), TableDirKind::Xsdt);
    assert_eq!(directory.entry_count(), ENTRY_COUNT_TWO);
    assert_eq!(backing[0], ADDR_A);
    assert_eq!(backing[1], ADDR_B);
    let rsdt = rsdt_table(&[RSDT_ADDR_A, RSDT_ADDR_B]);
    let mut small = [ZERO_U64; DIR_BACKING_TWO];
    let rdir = parse_table_dir(&rsdt, &mut small).expect("the well-formed RSDT must parse");
    assert_eq!(rdir.kind(), TableDirKind::Rsdt);
    assert_eq!(rdir.entry_count(), ENTRY_COUNT_TWO);
    assert_eq!(small[0], u64::from(RSDT_ADDR_A));
    let empty = xsdt_table(&[]);
    let mut none = [ZERO_U64; DIR_BACKING_TWO];
    let edir = parse_table_dir(&empty, &mut none).expect("the header-only XSDT must parse");
    assert_eq!(edir.entry_count(), ENTRY_COUNT_NONE);
}

/// Rejects every malformed directory length, the zero revision, the
/// wrong signature, the corrupted checksum, and the truncated slice.
// CEP:ID: CS-d51
// CEP:WHAT: Asserts BadLength (odd, below-header, beyond-slice), BadRevision, BadSignature, ChecksumFailed, and TruncatedHeader for mutated XSDT images.
// CEP:WHY: A hostile declared length is the direct path to overreading the table or the caller's backing; every malformed length class must classify deterministically (design.md 2.1; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run; no state escapes the scenario.
// CEP:ASSUMES: set_declared_length re-fixes the checksum window so the length arm is the only defect.
// CEP:COST: O(1) per parse; test-side only.
// CEP:EVIDENCE: cargo test -p civ-acpi test_table_dir_rejects_malformed_lengths.
#[test]
fn test_table_dir_rejects_malformed_lengths() {
    let mut odd = xsdt_table(&[ADDR_A]);
    set_declared_length(&mut odd, ODD_LENGTH);
    let mut odd_backing = [ZERO_U64; DIR_BACKING_ONE];
    assert_eq!(
        parse_table_dir(&odd, &mut odd_backing),
        Err(AcpiError::BadLength)
    );
    let mut below = xsdt_table(&[ADDR_A]);
    set_declared_length(&mut below, BELOW_HEADER_LENGTH);
    let mut below_backing = [ZERO_U64; DIR_BACKING_ONE];
    assert_eq!(
        parse_table_dir(&below, &mut below_backing),
        Err(AcpiError::BadLength)
    );
    let mut beyond = xsdt_table(&[ADDR_A, ADDR_B]);
    set_declared_length(&mut beyond, BEYOND_SLICE_LENGTH);
    let mut beyond_backing = [ZERO_U64; DIR_BACKING_TWO];
    assert_eq!(
        parse_table_dir(&beyond, &mut beyond_backing),
        Err(AcpiError::BadLength)
    );
    let mut zero_rev = xsdt_table(&[ADDR_A]);
    zero_rev[REV_OFF] = 0;
    let mut rev_backing = [ZERO_U64; DIR_BACKING_ONE];
    assert_eq!(
        parse_table_dir(&zero_rev, &mut rev_backing),
        Err(AcpiError::BadRevision)
    );
    let mut wrong_sig = xsdt_table(&[ADDR_A]);
    wrong_sig[SIG_LEN - 1] = b'Y';
    let mut sig_backing = [ZERO_U64; DIR_BACKING_ONE];
    assert_eq!(
        parse_table_dir(&wrong_sig, &mut sig_backing),
        Err(AcpiError::BadSignature)
    );
    let mut bad_sum = xsdt_table(&[ADDR_A]);
    bad_sum[CHECKSUM_OFF] = bad_sum[CHECKSUM_OFF].wrapping_add(ONE);
    let mut sum_backing = [ZERO_U64; DIR_BACKING_ONE];
    assert_eq!(
        parse_table_dir(&bad_sum, &mut sum_backing),
        Err(AcpiError::ChecksumFailed)
    );
    let truncated: Vec<u8> = xsdt_table(&[ADDR_A])[..TRUNCATED_TO].to_vec();
    let mut trunc_backing = [ZERO_U64; DIR_BACKING_ONE];
    assert_eq!(
        parse_table_dir(&truncated, &mut trunc_backing),
        Err(AcpiError::TruncatedHeader)
    );
}

/// Rejects zero directory entries at both positions and undersized
/// caller backing.
// CEP:ID: CS-d52
// CEP:WHAT: Asserts ZeroAddress for a zero entry at each position and BackingTooSmall for undersized backing.
// CEP:WHY: A zero directory entry is how firmware would point the kernel at a null table; the backing check is what keeps the exact-count loop from overrunning the caller's memory (threat model TM-1; CIV-REQ-002).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run; no state escapes the scenario.
// CEP:ASSUMES: All other fields remain well-formed.
// CEP:COST: O(1) per parse; test-side only.
// CEP:EVIDENCE: cargo test -p civ-acpi test_table_dir_rejects_zero_entry_and_small_backing.
#[test]
fn test_table_dir_rejects_zero_entry_and_small_backing() {
    let leading_zero = xsdt_table(&[0, ADDR_B]);
    let mut backing_zero = [ZERO_U64; DIR_BACKING_TWO];
    assert_eq!(
        parse_table_dir(&leading_zero, &mut backing_zero),
        Err(AcpiError::ZeroAddress)
    );
    let trailing_zero = xsdt_table(&[ADDR_A, 0]);
    let mut backing_trail = [ZERO_U64; DIR_BACKING_TWO];
    assert_eq!(
        parse_table_dir(&trailing_zero, &mut backing_trail),
        Err(AcpiError::ZeroAddress)
    );
    let table = xsdt_table(&[ADDR_A, ADDR_B]);
    let mut small = [ZERO_U64; DIR_BACKING_ONE];
    assert_eq!(
        parse_table_dir(&table, &mut small),
        Err(AcpiError::BackingTooSmall)
    );
}

/// Walks one packed entry inside an otherwise well-formed MADT.
// CEP:WHAT: Parses a well-formed MADT over one packed entry and walks it with a one-entry backing.
// CEP:WHY: Every entry-defect scenario differs only in its entry bytes; one harness keeps each assertion a single mutation away from a known-good baseline.
// CEP:STATUS: complete
// CEP:FAILURE: Propagates the walk's typed error unchanged.
// CEP:ASSUMES: Host test target; the fixed fields are well-formed by the table builder.
// CEP:COST: O(1) per walk; test-side only.
// CEP:EVIDENCE: the MADT rejection scenario.
fn walk_single(entry: &[u8]) -> Result<usize, AcpiError> {
    let table = madt_table(LOCAL_ADDR, 0, &[entry]);
    let madt = Madt::parse(&table).expect("the fixed fields must parse");
    let mut backing = [EMPTY_ENTRY];
    madt.entries(&mut backing)
}

/// Decodes every known MADT entry type exactly, skips unknown types
/// without error, and exposes the fixed fields.
// CEP:ID: CS-d53
// CEP:WHY: The decoded entries are the interrupt-routing contract (ticket CEP-127 consumer); exact field preservation and unknown-type tolerance are what the walk's acceptance means (design.md 1.2; CIV-REQ-001).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run; no state escapes the scenario.
// CEP:WHAT: Asserts MADT decode exactness for all three entry types plus an unknown type and the fixed-field accessors.
// CEP:ASSUMES: The entry builders produce exact-width checksum-correct streams.
// CEP:COST: O(1) per walk; test-side only.
// CEP:EVIDENCE: cargo test -p civ-acpi test_madt_walk_decodes_and_skips.
#[test]
fn test_madt_walk_decodes_and_skips() {
    let unknown = [TYPE_UNKNOWN, UNKNOWN_LEN as u8, 4, 4, 4, 4];
    let enabled = local_apic_entry(UID_A, APIC_ID_A, ENABLED_FLAGS);
    let ioapic = io_apic_entry(IOAPIC_ID_A, IOAPIC_ADDR_A, GSI_BASE_B);
    let override_entry = source_override_entry(ISA_BUS, IRQ_LEGACY, GSI_ISO, ISO_FLAGS);
    let disabled = local_apic_entry(UID_B, APIC_ID_B, DISABLED_FLAGS);
    let entries: Vec<&[u8]> = vec![&enabled, &ioapic, &override_entry, &unknown, &disabled];
    let table = madt_table(LOCAL_ADDR, MADT_FLAGS_PCAT, &entries);
    let madt = Madt::parse(&table).expect("the well-formed MADT must parse");
    assert_eq!(madt.local_apic_address(), LOCAL_ADDR);
    assert!(madt.pcat_compat());
    let mut backing = [EMPTY_ENTRY; DIR_BACKING_FIVE];
    let count = madt
        .entries(&mut backing)
        .expect("the well-formed stream must walk");
    assert_eq!(count, DECODED_FOUR);
    assert!(matches!(
        backing[0],
        MadtEntry::LocalApic {
            processor_uid: UID_A,
            apic_id: APIC_ID_A,
            enabled: true
        }
    ));
    assert!(matches!(
        backing[1],
        MadtEntry::IoApic {
            id: IOAPIC_ID_A,
            address: IOAPIC_ADDR_A,
            gsi_base: GSI_BASE_B
        }
    ));
    assert!(matches!(
        backing[2],
        MadtEntry::SourceOverride {
            bus: ISA_BUS,
            source_irq: IRQ_LEGACY,
            gsi: GSI_ISO,
            flags: ISO_FLAGS,
        }
    ));
    assert!(matches!(
        backing[3],
        MadtEntry::LocalApic {
            processor_uid: UID_B,
            apic_id: APIC_ID_B,
            enabled: false
        }
    ));
}

/// Rejects every MADT defect arm: sub-header entry length, entry
/// overrun, wrong known-type length, misaligned I/O-APIC address,
/// trailing bytes, undersized backing, zero local-APIC address, short
/// declared length, wrong signature, truncated slice, corrupted
/// checksum, and zero revision.
// CEP:ID: CS-d54
// CEP:WHAT: Asserts BadLength, EntryOverrun, BadAlignment, BackingTooSmall, ZeroAddress, BadSignature, TruncatedHeader, ChecksumFailed, and BadRevision for mutated MADT images.
// CEP:WHY: The walk is the crate's loop over the longest untrusted stream; every defect class must classify deterministically before any decoded value escapes (design.md 2.1; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run; no state escapes the scenario.
// CEP:ASSUMES: Mutations leave every other field well-formed; set_declared_length re-fixes the checksum window.
// CEP:COST: O(1) per walk; test-side only.
// CEP:EVIDENCE: cargo test -p civ-acpi test_madt_rejects_entry_defects.
#[test]
fn test_madt_rejects_entry_defects() {
    let len_one = [TYPE_LOCAL_APIC, BAD_LEN_ONE, 0, 0, 0, 0, 0, 0];
    assert_eq!(walk_single(&len_one), Err(AcpiError::BadLength));
    let overrun = [TYPE_LOCAL_APIC, OVERLONG_ENTRY_LEN, 0, 0, 0, 0, 0, 0];
    assert_eq!(walk_single(&overrun), Err(AcpiError::EntryOverrun));
    let wrong_len = [TYPE_LOCAL_APIC, WRONG_TYPE_LEN, 0, 0, 0, 0, 0, 0];
    assert_eq!(walk_single(&wrong_len), Err(AcpiError::BadLength));
    let misaligned = io_apic_entry(IOAPIC_ID_A, MISALIGNED_ADDR, GSI_BASE_A);
    assert_eq!(walk_single(&misaligned), Err(AcpiError::BadAlignment));
    let two_entries = madt_table(
        LOCAL_ADDR,
        0,
        &[
            &local_apic_entry(UID_A, APIC_ID_A, ENABLED_FLAGS),
            &local_apic_entry(UID_B, APIC_ID_B, ENABLED_FLAGS),
        ],
    );
    let madt_two = Madt::parse(&two_entries).expect("the fixed fields must parse");
    let mut backing_two = [EMPTY_ENTRY];
    assert_eq!(
        madt_two.entries(&mut backing_two),
        Err(AcpiError::BackingTooSmall)
    );
    let mut trailing = madt_table(
        LOCAL_ADDR,
        0,
        &[&local_apic_entry(UID_A, APIC_ID_A, ENABLED_FLAGS)],
    );
    set_declared_length(&mut trailing, MADT_FIXED_LEN as u32 + ONE as u32);
    let madt_trail = Madt::parse(&trailing).expect("the fixed fields must parse");
    let mut backing_trail = [EMPTY_ENTRY];
    assert_eq!(
        madt_trail.entries(&mut backing_trail),
        Err(AcpiError::EntryOverrun)
    );
    let zero_local = madt_table(0, 0, &[]);
    assert_eq!(Madt::parse(&zero_local), Err(AcpiError::ZeroAddress));
    let mut short_table = madt_table(LOCAL_ADDR, 0, &[]);
    set_declared_length(&mut short_table, BELOW_HEADER_LENGTH);
    assert_eq!(Madt::parse(&short_table), Err(AcpiError::BadLength));
    let mut wrong_sig = madt_table(LOCAL_ADDR, 0, &[]);
    wrong_sig[0] = b'X';
    assert_eq!(Madt::parse(&wrong_sig), Err(AcpiError::BadSignature));
    let truncated: Vec<u8> = madt_table(LOCAL_ADDR, 0, &[])[..TRUNCATED_TO].to_vec();
    assert_eq!(Madt::parse(&truncated), Err(AcpiError::TruncatedHeader));
    let mut bad_sum = madt_table(LOCAL_ADDR, 0, &[]);
    bad_sum[CHECKSUM_OFF] = bad_sum[CHECKSUM_OFF].wrapping_add(ONE);
    assert_eq!(Madt::parse(&bad_sum), Err(AcpiError::ChecksumFailed));
    let mut zero_rev = madt_table(LOCAL_ADDR, 0, &[]);
    zero_rev[REV_OFF] = 0;
    assert_eq!(Madt::parse(&zero_rev), Err(AcpiError::BadRevision));
}

/// Validates the FADT minimal fields, the reset-register consistency
/// arm, and the shared header arms through the FADT entry point.
// CEP:ID: CS-d55
// CEP:WHAT: Asserts FADT field decode, reset-flag consistency, ZeroAddress, BadLength for both insufficiency classes, BadSignature, ChecksumFailed, TruncatedHeader, and BadRevision.
// CEP:WHY: The FADT fields are the power-management and reboot contracts the kernel programs directly; bounds-before-read and the flag-versus-length consistency are the whole point of the minimal validation (design.md 2.1; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run; no state escapes the scenario.
// CEP:ASSUMES: The builder helpers produce checksum-correct images; the ACPI 1.0 form fails as insufficient by documented contract.
// CEP:COST: O(1) per parse; test-side only.
// CEP:EVIDENCE: cargo test -p civ-acpi test_fadt_validates_minimal_fields.
#[test]
fn test_fadt_validates_minimal_fields() {
    let with_reset = fadt_with_reset(SCI_A, PM1A_A, PM1B_A, RESET_FLAGS);
    let fadt = parse_fadt(&with_reset).expect("the well-formed FADT must parse");
    assert_eq!(fadt.sci_interrupt(), SCI_A);
    assert_eq!(fadt.pm1a_evt_blk(), PM1A_A);
    assert_eq!(fadt.pm1b_evt_blk(), PM1B_A);
    assert!(fadt.reset_register_supported());
    let minimal = fadt_table(SCI_A, PM1A_A, 0, 0);
    let no_reset = parse_fadt(&minimal).expect("the minimal FADT must parse");
    assert!(!no_reset.reset_register_supported());
    assert_eq!(no_reset.pm1b_evt_blk(), 0);
    let zero_pm1a = fadt_table(SCI_A, 0, PM1B_A, 0);
    assert_eq!(parse_fadt(&zero_pm1a), Err(AcpiError::ZeroAddress));
    let mut acpi_one = fadt_table(SCI_A, PM1A_A, 0, 0);
    set_declared_length(&mut acpi_one, ACPI_ONE_FADT_LEN);
    assert_eq!(parse_fadt(&acpi_one), Err(AcpiError::BadLength));
    let claimed = fadt_table(SCI_A, PM1A_A, 0, RESET_FLAGS);
    assert_eq!(parse_fadt(&claimed), Err(AcpiError::BadLength));
    let mut wrong_sig = fadt_table(SCI_A, PM1A_A, 0, 0);
    wrong_sig[0] = b'X';
    assert_eq!(parse_fadt(&wrong_sig), Err(AcpiError::BadSignature));
    let mut bad_sum = fadt_table(SCI_A, PM1A_A, 0, 0);
    bad_sum[CHECKSUM_OFF] = bad_sum[CHECKSUM_OFF].wrapping_add(ONE);
    assert_eq!(parse_fadt(&bad_sum), Err(AcpiError::ChecksumFailed));
    let truncated: Vec<u8> = fadt_table(SCI_A, PM1A_A, 0, 0)[..TRUNCATED_TO].to_vec();
    assert_eq!(parse_fadt(&truncated), Err(AcpiError::TruncatedHeader));
    let mut zero_rev = fadt_table(SCI_A, PM1A_A, 0, 0);
    zero_rev[REV_OFF] = 0;
    assert_eq!(parse_fadt(&zero_rev), Err(AcpiError::BadRevision));
}

/// Exercises the checksum arithmetic kernel, the codec round trips
/// and out-of-bounds rejections, and the fixed Display strings of
/// every error variant.
// CEP:ID: CS-d56
// CEP:WHAT: Asserts checksum sum, fixup, and validate behavior, codec round trips and boundary rejections, and the Display rendering of all ten variants.
// CEP:WHY: The checksum and codecs are the arithmetic and access kernels under every parser; their total behavior and exact boundaries are what the bounded proofs reduce to at unit scale (standards 61.4; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run; no state escapes the scenario.
// CEP:ASSUMES: Host test target; std formatting for the Display assertions only.
// CEP:COST: O(1) per assertion; test-side only.
// CEP:EVIDENCE: cargo test -p civ-acpi test_checksum_codec_round_trip_and_error_display.
#[test]
fn test_checksum_codec_round_trip_and_error_display() {
    let zero_sum = [SUM_MAX, ONE];
    assert_eq!(checksum_sum(&zero_sum), 0);
    assert!(matches!(validate(&zero_sum), Ok(())));
    let seed = [SUM_SEED];
    assert_eq!(checksum_byte(&seed), SUM_SEED.wrapping_neg());
    assert!(matches!(validate(&seed), Err(AcpiError::ChecksumFailed)));
    let empty: [u8; 0] = [];
    assert_eq!(checksum_sum(&empty), 0);
    let mut field = vec![0u8; BYTE_LEN_SIXTEEN];
    write_u64_le(&mut field, 0, ADDR_A).expect("the field write must fit");
    write_u32_le(&mut field, U32_SLOT_OFF, PM1A_A).expect("the field write must fit");
    write_u16_le(&mut field, U16_SLOT_OFF, SCI_A).expect("the field write must fit");
    assert_eq!(read_u64_le(&field, 0), Some(ADDR_A));
    assert_eq!(read_u32_le(&field, U32_SLOT_OFF), Some(PM1A_A));
    assert_eq!(read_u16_le(&field, U16_SLOT_OFF), Some(SCI_A));
    assert_eq!(read_u64_le(&field, EDGE_OFF), None);
    assert_eq!(
        read_u32_le(&field, U16_SLOT_OFF + U16_SLOT_OFF - U32_SLOT_OFF),
        None
    );
    assert_eq!(write_u64_le(&mut field, EDGE_OFF, ADDR_A), None);
    let texts = [
        (
            AcpiError::TruncatedHeader,
            "byte slice shorter than the fixed structure",
        ),
        (AcpiError::BadSignature, "table signature mismatch"),
        (
            AcpiError::BadRevision,
            "revision outside the supported dispatch",
        ),
        (
            AcpiError::ChecksumFailed,
            "table checksum does not sum to zero",
        ),
        (
            AcpiError::BadLength,
            "declared length is structurally invalid",
        ),
        (AcpiError::EntryOverrun, "entry extends past the table end"),
        (
            AcpiError::MissingXsdtAddress,
            "RSDP revision requires a nonzero XSDT address",
        ),
        (AcpiError::ZeroAddress, "required physical address is zero"),
        (
            AcpiError::BadAlignment,
            "I/O APIC address is not word-aligned",
        ),
        (
            AcpiError::BackingTooSmall,
            "output backing too small for decoded entries",
        ),
    ];
    for (error, text) in texts {
        assert_eq!(error.to_string(), text);
    }
}
