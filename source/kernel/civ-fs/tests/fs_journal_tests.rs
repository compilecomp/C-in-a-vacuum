// CEP:FILE: source/kernel/civ-fs/tests/fs_journal_tests.rs
// CEP:WHAT: Adversarial journal-module test matrix for the CIVFS model: forged journal records (unknown kind, WRITE without an open transaction, nested BEGIN, a write target below the journal region, a nonzero region tail) rejected at mount with byte-identical backings, and the direct journal append rule rejections (JournalNoCommit, JournalSequenceStale, JournalFull, payload and region shape mismatches, sequence floor and saturation, capacity exhaustion).
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 6.3 (journaling, transaction semantics) and 6.4 (crash consistency, malformed-filesystem handling) are the properties the journal module must have pinned before anything trusts a recovered log (threat models TM-1 and TM-2).
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state (every scenario owns its backing).
// CEP:ASSUMES: Tests run on the host target with std (owned Vec backings); the code under test stays no_std. The wide geometry (128-byte blocks, a six-block journal of five record slots) is the scenario basis.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation); every scenario formats its own backing.
// CEP:EVIDENCE: cargo test -p civ-fs output.
// CEP:SECURITY: Scenarios model the adversarial device (TM-1: resealed records with consistent checksums, torn tails) and the adversarial caller (TM-2: out-of-order appends, wrong payload shapes).
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-fs journal module append rules and recovery structure validation
// CEP:TEST-QUOTA: 2 of the crate's 10 scenario fns per change (the forged-journal structure matrix and the append-rule matrix); Kani bounded proofs per proofs_*.rs (5 harnesses)
// CEP:TEST-DISTRIBUTION: 2 worst-case/adversarial (100%)
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-fs output

//! Journal-module tests for the CIVFS model.

use civ_fs::codec::write_u32_le;
use civ_fs::journal::{
    self, JournalCursor, JOURNAL_FIRST_SEQ, JOURNAL_REC_BEGIN, JOURNAL_REC_WRITE,
    JREC_CHECKSUM_LEN, JREC_CHECKSUM_OFF, JREC_KIND_OFF, JREC_SEQ_OFF,
};
use civ_fs::superblock::{geometry_from_parts, Geometry, JOURNAL_FIXED_START};
use civ_fs::{checksum_bytes, format, mount, FormatParams, FsError};

/// The wide geometry: 128-byte blocks, a five-record journal, a three-per-
/// block inode table, and a five-entry directory.
const PARAMS_WIDE: FormatParams = FormatParams {
    block_size: 128,
    block_count: 19,
    inode_count: 4,
    journal_blocks: 6,
};
const WIDE_BLOCK_BYTES: usize = PARAMS_WIDE.block_size as usize;
const WIDE_JOURNAL_BYTES: usize = PARAMS_WIDE.journal_blocks as usize * WIDE_BLOCK_BYTES;
const WIDE_RECORD_SIZE: usize = 144;
const WIDE_JOURNAL_SPAN: usize = WIDE_JOURNAL_CAPACITY * WIDE_RECORD_SIZE;
const WIDE_JOURNAL_CAPACITY: usize = WIDE_JOURNAL_BYTES / WIDE_RECORD_SIZE;
const SHORT_REGION_BYTES: usize = WIDE_JOURNAL_BYTES - WIDE_BLOCK_BYTES;
const SHORT_BUFFER_LEN: usize = 8;
const SHORT_BUFFER: [u8; SHORT_BUFFER_LEN] = [7; SHORT_BUFFER_LEN];
const WIDE_BUFFER: [u8; WIDE_BLOCK_BYTES] = [0x5A; WIDE_BLOCK_BYTES];
const JOURNAL_SEQ_ONE: u32 = 1;
const JOURNAL_SEQ_TWO: u32 = 2;
const JOURNAL_SEQ_THREE: u32 = 3;
const JOURNAL_SEQ_FIVE: u32 = 5;
const JOURNAL_SEQ_SIX: u32 = 6;
const JOURNAL_SATURATED_SEQ: u32 = u32::MAX;
const JOURNAL_TARGET_ZERO: u32 = 0;
const JOURNAL_TARGET_ONE: u32 = 11;
const FORGED_RECORD_INDEX_ZERO: usize = 0;
const FORGED_RECORD_INDEX_ONE: usize = 1;
const FORGED_RECORD_KIND: u8 = 7;
const FORGED_TAIL_BYTE: u8 = 1;

// CEP:WHAT: Formats a fresh CIVFS image of the given parameters into an owned zeroed backing.
// CEP:WHY: Every scenario starts from the canonical image the format path produces, so forgeries are the only difference under test.
// CEP:STATUS: complete
// CEP:FAILURE: Panics if the parameters are invalid (test-only; the const parameter sets are valid).
// CEP:ASSUMES: Host test target; the backing size is exactly block_count times block_size.
// CEP:COST: O(backing bytes) format pass per call.
// CEP:EVIDENCE: every scenario in this file.
// CEP:SECURITY: writes the canonical image only.
fn fresh_backing(params: FormatParams) -> Vec<u8> {
    let total = params.block_count as usize * params.block_size as usize;
    let mut backing = vec![0; total];
    format(&mut backing, params).unwrap();
    backing
}

// CEP:WHAT: Builds the validated geometry of the wide parameter set.
// CEP:WHY: The journal-rule and forgery scenarios slice the wide journal region through this geometry.
// CEP:STATUS: complete
// CEP:FAILURE: none (the const parameter set is valid).
// CEP:ASSUMES: PARAMS_WIDE is mountable.
// CEP:COST: O(1) validation.
// CEP:EVIDENCE: the journal-rule scenarios in this file.
// CEP:SECURITY: derived from const parameters.
fn wide_geometry() -> Geometry {
    geometry_from_parts(
        PARAMS_WIDE.block_size,
        PARAMS_WIDE.block_count,
        PARAMS_WIDE.inode_count,
        JOURNAL_FIXED_START,
        PARAMS_WIDE.journal_blocks,
    )
    .unwrap()
}

// CEP:WHAT: Seals a forged journal record: zeroes the checksum field, folds the checksum over the record, and stores it.
// CEP:WHY: The forged-journal arms need structurally invalid records whose checksums are valid, so the structural checks are the rejection under test, not torn-write detection.
// CEP:STATUS: complete
// CEP:FAILURE: Panics on a short record (test-only).
// CEP:ASSUMES: The record slice is record-sized and the checksum field lies inside it.
// CEP:COST: O(record size) checksum pass.
// CEP:EVIDENCE: the forged-journal scenarios.
// CEP:SECURITY: writes a consistent checksum over forged bytes (the documented TM-1 residual).
fn seal_record(record: &mut [u8]) {
    for byte in &mut record[JREC_CHECKSUM_OFF..JREC_CHECKSUM_OFF + JREC_CHECKSUM_LEN] {
        *byte = 0;
    }
    let checksum = checksum_bytes(record);
    write_u32_le(record, JREC_CHECKSUM_OFF, checksum).unwrap();
}

// CEP:WHAT: Forges one whole journal record (zeroed, then kind and sequence set, then sealed) at a record index.
// CEP:WHY: The unknown-kind, unopened-write, and nested-begin arms need records the append path would never produce.
// CEP:STATUS: complete
// CEP:FAILURE: Panics when the record does not fit the region (test-only).
// CEP:ASSUMES: The region slice covers the record slots of the wide geometry.
// CEP:COST: O(record size).
// CEP:EVIDENCE: the forged-journal scenarios.
// CEP:SECURITY: writes the forged record only.
fn forge_journal_record(region: &mut [u8], index: usize, kind: u8, seq: u32) {
    let start = index * WIDE_RECORD_SIZE;
    let record = &mut region[start..start + WIDE_RECORD_SIZE];
    for byte in record.iter_mut() {
        *byte = 0;
    }
    record[JREC_KIND_OFF] = kind;
    write_u32_le(record, JREC_SEQ_OFF, seq).unwrap();
    seal_record(record);
}

// CEP:WHAT: Borrows the journal region of a wide-geometry backing mutably.
// CEP:WHY: The forged-journal arms address records inside the real region of a formatted backing.
// CEP:STATUS: complete
// CEP:FAILURE: none over a wide-geometry backing.
// CEP:ASSUMES: The backing was formatted with PARAMS_WIDE.
// CEP:COST: O(1) slicing.
// CEP:EVIDENCE: the forged-journal scenarios.
// CEP:SECURITY: hands out a mutable view of scenario-owned bytes.
fn journal_region(backing: &mut [u8]) -> &mut [u8] {
    let geometry = wide_geometry();
    let (offset, length) = journal::region_bounds(&geometry);
    &mut backing[offset..offset + length]
}

// CEP:WHAT: Builds a wide-geometry backing whose journal holds one begun transaction of the given sequence.
// CEP:WHY: The forged-journal arms start from a real BEGIN record so the forged follower is the only difference.
// CEP:STATUS: complete
// CEP:FAILURE: Panics if the append is rejected (test-only).
// CEP:ASSUMES: PARAMS_WIDE formatting.
// CEP:COST: O(record) append.
// CEP:EVIDENCE: the forged-journal scenarios.
// CEP:SECURITY: writes the canonical BEGIN record.
fn begun_backing(seq: u32) -> Vec<u8> {
    let mut backing = fresh_backing(PARAMS_WIDE);
    let geometry = wide_geometry();
    let layout = journal::layout_for(&geometry);
    let (offset, length) = journal::region_bounds(&geometry);
    let region = &mut backing[offset..offset + length];
    let mut cursor = journal::fresh_cursor(JOURNAL_FIRST_SEQ);
    journal::append_begin(region, &layout, &mut cursor, seq).unwrap();
    backing
}

// CEP:WHAT: Reconstructs a cursor with one open transaction and one used record.
// CEP:WHY: The target-below-region arm appends a WRITE through the real append path after the begun backing.
// CEP:STATUS: complete
// CEP:FAILURE: none; a constructed value.
// CEP:ASSUMES: The journal holds exactly the BEGIN record of the given sequence.
// CEP:COST: O(1).
// CEP:EVIDENCE: the journal-target forgery arm.
// CEP:SECURITY: a reconstructed model state (test input).
fn open_cursor(seq: u32) -> JournalCursor {
    JournalCursor {
        open_seq: Some(seq),
        next_seq: seq + 1,
        used: FORGED_RECORD_INDEX_ONE,
        txn_ops: 0,
    }
}

// CEP:WHAT: Rejects an unknown journal record kind.
// CEP:WHY: design.md 6.4 crash consistency with threat model TM-1: a structurally invalid journal fails closed before any write is applied.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: PARAMS_WIDE formatting with a begun transaction.
// CEP:COST: one forged record and one mount.
// CEP:EVIDENCE: test_forged_journal_structure_rejected.
// CEP:SECURITY: models the malicious device (TM-1) with a resealed record.
fn assert_unknown_record_kind_rejected() {
    let mut backing = begun_backing(JOURNAL_SEQ_FIVE);
    forge_journal_record(
        journal_region(&mut backing),
        FORGED_RECORD_INDEX_ONE,
        FORGED_RECORD_KIND,
        JOURNAL_SEQ_FIVE,
    );
    let baseline = backing.clone();
    assert_eq!(
        mount(&mut backing).unwrap_err(),
        FsError::ReplayMismatch,
        "the unknown record kind was accepted at recovery"
    );
    assert_eq!(
        backing, baseline,
        "the structural rejection mutated the backing"
    );
}

// CEP:WHAT: Rejects a WRITE record with no open transaction.
// CEP:WHY: design.md 6.3 transaction semantics: writes outside an open BEGIN are structurally invalid at recovery.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: PARAMS_WIDE formatting.
// CEP:COST: one forged record and one mount.
// CEP:EVIDENCE: test_forged_journal_structure_rejected.
// CEP:SECURITY: models the malicious device (TM-1) with a resealed record.
fn assert_unopened_write_rejected() {
    let mut backing = fresh_backing(PARAMS_WIDE);
    forge_journal_record(
        journal_region(&mut backing),
        FORGED_RECORD_INDEX_ZERO,
        JOURNAL_REC_WRITE,
        JOURNAL_SEQ_ONE,
    );
    let baseline = backing.clone();
    assert_eq!(
        mount(&mut backing).unwrap_err(),
        FsError::ReplayMismatch,
        "the write without a begin was accepted at recovery"
    );
    assert_eq!(
        backing, baseline,
        "the structural rejection mutated the backing"
    );
}

// CEP:WHAT: Rejects a BEGIN record inside an open transaction.
// CEP:WHY: design.md 6.3 transaction semantics: nested begins are structurally invalid at recovery.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: PARAMS_WIDE formatting with a begun transaction.
// CEP:COST: one forged record and one mount.
// CEP:EVIDENCE: test_forged_journal_structure_rejected.
// CEP:SECURITY: models the malicious device (TM-1) with a resealed record.
fn assert_nested_begin_rejected() {
    let mut backing = begun_backing(JOURNAL_SEQ_FIVE);
    forge_journal_record(
        journal_region(&mut backing),
        FORGED_RECORD_INDEX_ONE,
        JOURNAL_REC_BEGIN,
        JOURNAL_SEQ_THREE,
    );
    let baseline = backing.clone();
    assert_eq!(
        mount(&mut backing).unwrap_err(),
        FsError::ReplayMismatch,
        "the nested begin was accepted at recovery"
    );
    assert_eq!(
        backing, baseline,
        "the structural rejection mutated the backing"
    );
}

// CEP:WHAT: Rejects a journaled write whose target lies below the journal region.
// CEP:WHY: design.md 6.3 journaling: every replay write target must lie after the journal region so recovery never rewrites the log it is reading.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: PARAMS_WIDE formatting with a begun transaction.
// CEP:COST: one append and one mount.
// CEP:EVIDENCE: test_forged_journal_structure_rejected.
// CEP:SECURITY: models the malicious device (TM-1) through the real append path.
fn assert_journal_target_below_region_rejected() {
    let mut backing = begun_backing(JOURNAL_SEQ_FIVE);
    let geometry = wide_geometry();
    let layout = journal::layout_for(&geometry);
    let (offset, length) = journal::region_bounds(&geometry);
    let region = &mut backing[offset..offset + length];
    let mut cursor = open_cursor(JOURNAL_SEQ_FIVE);
    journal::append_write(
        region,
        &layout,
        &mut cursor,
        JOURNAL_SEQ_FIVE,
        JOURNAL_TARGET_ZERO,
        &WIDE_BUFFER,
    )
    .unwrap();
    let baseline = backing.clone();
    assert_eq!(
        mount(&mut backing).unwrap_err(),
        FsError::ReplayMismatch,
        "the write target below the journal region was accepted"
    );
    assert_eq!(
        backing, baseline,
        "the structural rejection mutated the backing"
    );
}

// CEP:WHAT: Rejects nonzero trailing bytes of the journal region.
// CEP:WHY: design.md 6.4 malformed-filesystem handling: the region beyond the whole records must be zero or the log is structurally invalid.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: PARAMS_WIDE formatting (the region carries a record tail).
// CEP:COST: one poke and one mount.
// CEP:EVIDENCE: test_forged_journal_structure_rejected.
// CEP:SECURITY: models the malicious device (TM-1).
fn assert_nonzero_journal_tail_rejected() {
    let mut backing = fresh_backing(PARAMS_WIDE);
    let geometry = wide_geometry();
    let (offset, _) = journal::region_bounds(&geometry);
    backing[offset + WIDE_JOURNAL_SPAN] = FORGED_TAIL_BYTE;
    let baseline = backing.clone();
    assert_eq!(
        mount(&mut backing).unwrap_err(),
        FsError::ReplayMismatch,
        "the nonzero journal tail was accepted"
    );
    assert_eq!(
        backing, baseline,
        "the structural rejection mutated the backing"
    );
}

// CEP:WHAT: Rejects journal writes without an open transaction, begins while a transaction is open, and writes with a stale sequence.
// CEP:WHY: design.md 6.3 transaction semantics: the append path enforces the open-transaction and monotonic-sequence rules with typed rejections.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: a wide-geometry journal region.
// CEP:COST: four append calls.
// CEP:EVIDENCE: test_journal_append_rules_rejected.
// CEP:SECURITY: models the malicious caller (TM-2).
fn assert_journal_opening_rules_rejected() {
    let mut region = [0; WIDE_JOURNAL_BYTES];
    let geometry = wide_geometry();
    let layout = journal::layout_for(&geometry);
    let mut cursor = journal::fresh_cursor(JOURNAL_FIRST_SEQ);
    assert_eq!(
        journal::append_write(
            &mut region,
            &layout,
            &mut cursor,
            JOURNAL_SEQ_ONE,
            JOURNAL_TARGET_ONE,
            &WIDE_BUFFER
        )
        .unwrap_err(),
        FsError::JournalNoCommit,
        "the write without a begin was accepted"
    );
    journal::append_begin(&mut region, &layout, &mut cursor, JOURNAL_SEQ_FIVE).unwrap();
    assert_eq!(
        journal::append_begin(&mut region, &layout, &mut cursor, JOURNAL_SEQ_SIX).unwrap_err(),
        FsError::JournalNoCommit,
        "the begin inside an open transaction was accepted"
    );
    assert_eq!(
        journal::append_write(
            &mut region,
            &layout,
            &mut cursor,
            JOURNAL_SEQ_SIX,
            JOURNAL_TARGET_ONE,
            &WIDE_BUFFER
        )
        .unwrap_err(),
        FsError::JournalSequenceStale,
        "the write with a stale sequence was accepted"
    );
}

// CEP:WHAT: Rejects a write payload of the wrong length and an append into a short region slice.
// CEP:WHY: design.md 6.3 journaling: the record payload is block-sized and the region must cover the layout; both mismatches are typed BufferTooSmall rejections.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: a wide-geometry journal region with an open transaction.
// CEP:COST: two append calls.
// CEP:EVIDENCE: test_journal_append_rules_rejected.
// CEP:SECURITY: models the malicious caller (TM-2).
fn assert_journal_payload_shapes_rejected() {
    let mut region = [0; WIDE_JOURNAL_BYTES];
    let geometry = wide_geometry();
    let layout = journal::layout_for(&geometry);
    let mut cursor = journal::fresh_cursor(JOURNAL_FIRST_SEQ);
    journal::append_begin(&mut region, &layout, &mut cursor, JOURNAL_SEQ_ONE).unwrap();
    assert_eq!(
        journal::append_write(
            &mut region,
            &layout,
            &mut cursor,
            JOURNAL_SEQ_ONE,
            JOURNAL_TARGET_ONE,
            &SHORT_BUFFER
        )
        .unwrap_err(),
        FsError::BufferTooSmall,
        "the wrong-length payload was accepted"
    );
    let mut short_region = [0; SHORT_REGION_BYTES];
    assert_eq!(
        journal::append_begin(&mut short_region, &layout, &mut cursor, JOURNAL_SEQ_ONE)
            .unwrap_err(),
        FsError::BufferTooSmall,
        "the short region was accepted"
    );
}

// CEP:WHAT: Rejects a BEGIN below the cursor's sequence floor and at the saturated sequence.
// CEP:WHY: design.md 6.3 transaction semantics: sequence numbers are strictly monotonic and never saturate (the domain reserves the top value).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: a wide-geometry journal region with one committed transaction.
// CEP:COST: three append calls.
// CEP:EVIDENCE: test_journal_append_rules_rejected.
// CEP:SECURITY: models the malicious caller (TM-2).
fn assert_stale_sequence_rejected() {
    let mut region = [0; WIDE_JOURNAL_BYTES];
    let geometry = wide_geometry();
    let layout = journal::layout_for(&geometry);
    let mut cursor = journal::fresh_cursor(JOURNAL_FIRST_SEQ);
    journal::append_begin(&mut region, &layout, &mut cursor, JOURNAL_SEQ_FIVE).unwrap();
    journal::append_commit(&mut region, &layout, &mut cursor, JOURNAL_SEQ_FIVE).unwrap();
    assert_eq!(
        journal::append_begin(&mut region, &layout, &mut cursor, JOURNAL_SEQ_FIVE).unwrap_err(),
        FsError::JournalSequenceStale,
        "the sequence at the floor was accepted"
    );
    assert_eq!(
        journal::append_begin(&mut region, &layout, &mut cursor, JOURNAL_SATURATED_SEQ)
            .unwrap_err(),
        FsError::JournalSequenceStale,
        "the saturated sequence was accepted"
    );
}

// CEP:WHAT: Rejects the next append after the record space is exhausted.
// CEP:WHY: design.md 6.3 journaling: the fixed record region fills exactly and the next append is the typed JournalFull rejection.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: a wide-geometry journal region (five record slots).
// CEP:COST: five appends and one rejection.
// CEP:EVIDENCE: test_journal_append_rules_rejected.
// CEP:SECURITY: models the resource-exhaustion boundary.
fn assert_journal_capacity_exhausted() {
    let mut region = [0; WIDE_JOURNAL_BYTES];
    let geometry = wide_geometry();
    let layout = journal::layout_for(&geometry);
    let mut cursor = journal::fresh_cursor(JOURNAL_FIRST_SEQ);
    journal::append_begin(&mut region, &layout, &mut cursor, JOURNAL_SEQ_ONE).unwrap();
    journal::append_write(
        &mut region,
        &layout,
        &mut cursor,
        JOURNAL_SEQ_ONE,
        JOURNAL_TARGET_ONE,
        &WIDE_BUFFER,
    )
    .unwrap();
    journal::append_write(
        &mut region,
        &layout,
        &mut cursor,
        JOURNAL_SEQ_ONE,
        JOURNAL_TARGET_ONE,
        &WIDE_BUFFER,
    )
    .unwrap();
    journal::append_write(
        &mut region,
        &layout,
        &mut cursor,
        JOURNAL_SEQ_ONE,
        JOURNAL_TARGET_ONE,
        &WIDE_BUFFER,
    )
    .unwrap();
    journal::append_commit(&mut region, &layout, &mut cursor, JOURNAL_SEQ_ONE).unwrap();
    assert_eq!(
        journal::append_begin(&mut region, &layout, &mut cursor, JOURNAL_SEQ_TWO).unwrap_err(),
        FsError::JournalFull,
        "the exhausted journal accepted another record"
    );
}

#[test]
// CEP:WHAT: Pins the forged-journal structural rejection matrix with byte-identical backings.
// CEP:WHY: design.md 6.4 crash consistency with threat model TM-1: a structurally invalid journal fails closed before any application.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: PARAMS_WIDE images with resealed or mis-targeted records.
// CEP:COST: five mounts.
// CEP:EVIDENCE: cargo test -p civ-fs.
// CEP:SECURITY: adversarial-dominant (forged device bytes with consistent checksums).
fn test_forged_journal_structure_rejected() {
    assert_unknown_record_kind_rejected();
    assert_unopened_write_rejected();
    assert_nested_begin_rejected();
    assert_journal_target_below_region_rejected();
    assert_nonzero_journal_tail_rejected();
}

#[test]
// CEP:WHAT: Pins the journal append rule rejections: JournalNoCommit, JournalSequenceStale, JournalFull, and the payload and region shape rejections.
// CEP:WHY: design.md 6.3 transaction semantics and journaling: the append path enforces the open-transaction, monotonic-sequence, and space rules with typed rejections.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: wide-geometry journal regions.
// CEP:COST: bounded append runs.
// CEP:EVIDENCE: cargo test -p civ-fs.
// CEP:SECURITY: adversarial-dominant (malicious caller sequences).
fn test_journal_append_rules_rejected() {
    assert_journal_opening_rules_rejected();
    assert_journal_payload_shapes_rejected();
    assert_stale_sequence_rejected();
    assert_journal_capacity_exhausted();
}
