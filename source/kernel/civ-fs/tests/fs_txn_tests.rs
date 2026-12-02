// CEP:FILE: source/kernel/civ-fs/tests/fs_txn_tests.rs
// CEP:WHAT: Adversarial transaction-semantics test matrix for the CIVFS facade and bitmap module: crash before and after the journal COMMIT marker (discard versus exact replay, idempotent recovery), transactional facade rejections with a byte-identical backing, resource-exhaustion bounds (directory, inode table, bitmap, extent array), and the direct bitmap module rejections (double free, out-of-range probes, forged images, distinct allocation with exact accounting to exhaustion).
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 6.3 (transaction semantics, crash recovery, metadata ordering, free-space management) and 6.4 (crash consistency, malformed-filesystem handling) are the properties the mutation core must have pinned (threat models TM-1 and TM-2).
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state (every scenario owns its backing).
// CEP:ASSUMES: Tests run on the host target with std (owned Vec backings); the code under test stays no_std. Three geometries are exercised: the 64-byte-block forged-crash geometry, a 128-byte-block wide geometry, and a packed geometry with a two-entry directory and a nine-block free data region.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation); every scenario formats and mounts its own backing.
// CEP:EVIDENCE: cargo test -p civ-fs output.
// CEP:SECURITY: Scenarios model the crash adversary (the COMMIT marker is the documented crash point), the adversarial device (TM-1: torn journals), and the adversarial caller (TM-2: malformed names, out-of-range indices, wrong buffer lengths, double frees).
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-fs format/mount/mutation facade transaction core and the bitmap module
// CEP:TEST-QUOTA: 5 of the crate's 10 scenario fns per change (crash consistency, transactional rejections, resource exhaustion, and the bitmap module matrix); Kani bounded proofs per proofs_*.rs (5 harnesses)
// CEP:TEST-DISTRIBUTION: 4 worst-case/adversarial (80%), 1 middle (20%: the committed-crash replay scenario carries the durable-write happy path); happy paths are embedded inside the crash, rejection, and exhaustion scenarios
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-fs output

//! Transaction-semantics tests for the CIVFS facade and bitmap module.

use civ_fs::bitmap::{self, BitmapState};
use civ_fs::journal::{self, JOURNAL_FIRST_SEQ};
use civ_fs::superblock::{geometry_from_parts, Geometry, JOURNAL_FIXED_START};
use civ_fs::{format, mount, FormatParams, FsError, ROOT_INODE_INDEX};

/// The forged-crash geometry: 64-byte blocks, a four-record journal, a
/// four-slot inode table, and a small data region.
const PARAMS_FORGED: FormatParams = FormatParams {
    block_size: 64,
    block_count: 16,
    inode_count: 4,
    journal_blocks: 5,
};
/// The wide geometry: 128-byte blocks, a five-record journal, a three-per-
/// block inode table, and a five-entry directory.
const PARAMS_WIDE: FormatParams = FormatParams {
    block_size: 128,
    block_count: 19,
    inode_count: 4,
    journal_blocks: 6,
};
/// The packed geometry: 64-byte blocks, a two-entry directory, an
/// eight-slot inode table, and a nine-block free data region.
const PARAMS_PACKED: FormatParams = FormatParams {
    block_size: 64,
    block_count: 27,
    inode_count: 8,
    journal_blocks: 7,
};
const FORGED_BLOCK_BYTES: usize = PARAMS_FORGED.block_size as usize;
const FORGED_FREE_BLOCKS: u32 = 4;
const WIDE_BLOCK_BYTES: usize = PARAMS_WIDE.block_size as usize;
const WIDE_BUFFER: [u8; WIDE_BLOCK_BYTES] = [0x5A; WIDE_BLOCK_BYTES];
const PACKED_BLOCK_BYTES: usize = PARAMS_PACKED.block_size as usize;
const PACKED_BUFFER: [u8; PACKED_BLOCK_BYTES] = [0x3C; PACKED_BLOCK_BYTES];
const PACKED_FREE_BLOCKS: u32 = 9;
const EXTENT_FRAGMENT_ROUNDS: u32 = 4;
const PACKED_NAMES: [&[u8]; 3] = [b"aaa", b"bbb", b"ccc"];
const WIDE_NAMES: [&[u8]; 4] = [b"one", b"two", b"three", b"four"];
const WIDE_FILE_SLOTS: usize = 3;
const FILE_SLOT_ONE: u32 = 1;
const FILE_SLOT_TWO: u32 = 2;
const INDEX_BEYOND_TABLE: u32 = 9;
const OFFSET_AT_EDGE: u32 = 1;
const OFFSET_BEYOND_EDGE: u32 = 2;
const NAME_A: &[u8] = b"alpha";
const NAME_MISSING: &[u8] = b"omega";
const NAME_BAD: &[u8] = b"al\0pha";
const CRASH_TARGET_BLOCK: u32 = 12;
const CRASH_MARKER: u8 = 0xA7;
const CRASH_PAYLOAD: [u8; FORGED_BLOCK_BYTES] = [CRASH_MARKER; FORGED_BLOCK_BYTES];
const ZERO_BLOCK: [u8; FORGED_BLOCK_BYTES] = [0; FORGED_BLOCK_BYTES];
const SHORT_BUFFER_LEN: usize = 8;
const SHORT_BUFFER: [u8; SHORT_BUFFER_LEN] = [7; SHORT_BUFFER_LEN];
const JOURNAL_SEQ_ONE: u32 = 1;
const BITMAP_BITS: u32 = 16;
const BITMAP_META_BITS: u32 = 4;
const BITMAP_META_BYTE: u8 = 0x0F;
const BITMAP_CLEAR_META_BYTE: u8 = 0x07;
const BITMAP_FREE: u32 = 12;
const BITMAP_ROUNDS: usize = 12;
const BITMAP_META_PROBE_BIT: u32 = 0;
const FORGED_TAIL_BYTE: u8 = 1;

// CEP:WHAT: Formats a fresh CIVFS image of the given parameters into an owned zeroed backing.
// CEP:WHY: Every scenario starts from the canonical image the format path produces, so forgeries and crash prefixes are the only difference under test.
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

// CEP:WHAT: Builds the validated geometry of the forged-crash parameter set.
// CEP:WHY: The crash scenarios address blocks through the derived region map of this geometry.
// CEP:STATUS: complete
// CEP:FAILURE: none (the const parameter set is valid).
// CEP:ASSUMES: PARAMS_FORGED is mountable.
// CEP:COST: O(1) validation.
// CEP:EVIDENCE: the crash-recovery scenarios in this file.
// CEP:SECURITY: derived from const parameters.
fn forged_geometry() -> Geometry {
    geometry_from_parts(
        PARAMS_FORGED.block_size,
        PARAMS_FORGED.block_count,
        PARAMS_FORGED.inode_count,
        JOURNAL_FIXED_START,
        PARAMS_FORGED.journal_blocks,
    )
    .unwrap()
}

// CEP:WHAT: Copies one block of a backing into an owned value for equality witnesses.
// CEP:WHY: The crash scenarios compare whole block images before and after recovery.
// CEP:STATUS: complete
// CEP:FAILURE: Panics on an out-of-range block (test-only witness).
// CEP:ASSUMES: The block index is below the parameter set's block count.
// CEP:COST: O(block size) copy.
// CEP:EVIDENCE: the crash-recovery scenarios.
// CEP:SECURITY: reads scenario-owned bytes only.
fn block_copy(backing: &[u8], params: FormatParams, block: u32) -> Vec<u8> {
    let size = params.block_size as usize;
    let start = block as usize * size;
    backing[start..start + size].to_vec()
}

// CEP:WHAT: Appends the crash-simulation transaction to a formatted backing: BEGIN, one WRITE of the crash payload to the crash target, and the COMMIT marker only when the crash bit is clear.
// CEP:WHY: The crash scenarios need the journal to hold exactly the uncommitted prefix or the committed transaction the design's crash point describes.
// CEP:STATUS: complete
// CEP:FAILURE: Panics if an append is rejected (test-only; the parameters are valid).
// CEP:ASSUMES: The backing was formatted with PARAMS_FORGED and the journal region is empty.
// CEP:COST: O(record size) per record.
// CEP:EVIDENCE: the crash-recovery scenarios.
// CEP:SECURITY: writes the canonical journal records of the simulated mutation.
fn append_crash_transaction(backing: &mut [u8], commit: bool) {
    let geometry = forged_geometry();
    let layout = journal::layout_for(&geometry);
    let (offset, length) = journal::region_bounds(&geometry);
    let region = &mut backing[offset..offset + length];
    let mut cursor = journal::fresh_cursor(JOURNAL_FIRST_SEQ);
    journal::append_begin(region, &layout, &mut cursor, JOURNAL_SEQ_ONE).unwrap();
    journal::append_write(
        region,
        &layout,
        &mut cursor,
        JOURNAL_SEQ_ONE,
        CRASH_TARGET_BLOCK,
        &CRASH_PAYLOAD,
    )
    .unwrap();
    if commit {
        journal::append_commit(region, &layout, &mut cursor, JOURNAL_SEQ_ONE).unwrap();
    }
}

// CEP:ID: CS-d239
// CEP:WHAT: Runs one crash-recovery scenario: appends the crash transaction with the symbolic commit bit, mounts, asserts the mount succeeds with the exact free count, checks the crash target holds the payload exactly when the transaction committed and the pre-crash image otherwise, and proves idempotence by mounting twice more with a byte-identical backing.
// CEP:WHY: design.md 6.3 journaling, transaction semantics, metadata ordering, and crash recovery: the COMMIT marker is the crash point, the partial trailing transaction is discarded, the committed writes replay exactly, and recovery is idempotent (design.md 6.4 crash consistency).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: PARAMS_FORGED formatting; the crash target is a free data block no inode claims.
// CEP:COST: One format, one journal append pass, and three mounts.
// CEP:EVIDENCE: test_partial_journal_crash_discarded and test_committed_journal_crash_replayed.
// CEP:SECURITY: models the crash adversary at the documented crash point.
fn assert_journal_crash_recovery(commit: bool) -> [u8; FORGED_BLOCK_BYTES] {
    let mut backing = fresh_backing(PARAMS_FORGED);
    append_crash_transaction(&mut backing, commit);
    let before = block_copy(&backing, PARAMS_FORGED, CRASH_TARGET_BLOCK);
    {
        let fs = mount(&mut backing).unwrap();
        assert_eq!(
            fs.free_blocks(),
            FORGED_FREE_BLOCKS,
            "mount after the crash miscounted the free blocks"
        );
    }
    let target = block_copy(&backing, PARAMS_FORGED, CRASH_TARGET_BLOCK);
    if commit {
        assert_eq!(
            target, CRASH_PAYLOAD,
            "the committed payload was not replayed into the data area"
        );
    } else {
        assert_eq!(
            target, before,
            "the discarded transaction mutated the data area"
        );
        assert_eq!(
            target, ZERO_BLOCK,
            "the partial transaction's payload reached the data area"
        );
    }
    let after = backing.clone();
    mount(&mut backing).unwrap();
    assert_eq!(
        backing, after,
        "a second mount after recovery was not idempotent"
    );
    target.try_into().unwrap()
}

// CEP:ID: CS-d240
// CEP:WHAT: Runs the transactional-rejection matrix over a mounted wide filesystem: after one journaled create and one journaled append that read back byte-exactly, a duplicate name, a malformed name, a wrong-length write buffer, an out-of-table index, a free slot, the directory inode, an offset beyond the append edge, a wrong-length read buffer, an offset at the read edge, and a missing lookup name are each rejected with the documented typed error, and the backing stays byte-identical through every rejection.
// CEP:WHY: design.md 6.3 transaction semantics: every mutation-boundary rejection must be typed and transactional (threat model TM-2), and the journaled happy path must read back exactly.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: PARAMS_WIDE formatting; the first create occupies inode slot one.
// CEP:COST: Two mounts, two journaled mutations, and eleven rejection calls.
// CEP:EVIDENCE: test_mutation_rejections_transactional.
// CEP:SECURITY: models the malicious caller (TM-2) argument for argument.
fn assert_transactional_rejections() -> Vec<u8> {
    let mut backing = fresh_backing(PARAMS_WIDE);
    {
        let mut fs = mount(&mut backing).unwrap();
        let index = fs.create_file(NAME_A).unwrap();
        fs.write_file_block(index, 0, &WIDE_BUFFER).unwrap();
        let mut read_back = [0; WIDE_BLOCK_BYTES];
        fs.read_file_block(index, 0, &mut read_back).unwrap();
        assert_eq!(
            read_back, WIDE_BUFFER,
            "the journaled write did not read back exactly"
        );
        assert_eq!(
            fs.file_size(index).unwrap(),
            WIDE_BLOCK_BYTES as u32,
            "the file size did not grow to the written block"
        );
    }
    let baseline = backing.clone();
    {
        let mut fs = mount(&mut backing).unwrap();
        assert_eq!(
            fs.create_file(NAME_A).unwrap_err(),
            FsError::NameDuplicate,
            "the duplicate name was created"
        );
        assert_eq!(
            fs.create_file(NAME_BAD).unwrap_err(),
            FsError::NameInvalid,
            "the malformed name was created"
        );
        assert_eq!(
            fs.write_file_block(FILE_SLOT_ONE, 0, &SHORT_BUFFER)
                .unwrap_err(),
            FsError::BufferTooSmall,
            "the wrong-length write buffer was accepted"
        );
        assert_eq!(
            fs.write_file_block(INDEX_BEYOND_TABLE, 0, &WIDE_BUFFER)
                .unwrap_err(),
            FsError::InodeIndexInvalid,
            "the out-of-table index was accepted"
        );
        assert_eq!(
            fs.write_file_block(FILE_SLOT_TWO, 0, &WIDE_BUFFER)
                .unwrap_err(),
            FsError::InodeNotFound,
            "the free slot was written"
        );
        assert_eq!(
            fs.write_file_block(ROOT_INODE_INDEX, 0, &WIDE_BUFFER)
                .unwrap_err(),
            FsError::NotAFile,
            "the directory inode was written as a file"
        );
        assert_eq!(
            fs.write_file_block(FILE_SLOT_ONE, OFFSET_BEYOND_EDGE, &WIDE_BUFFER)
                .unwrap_err(),
            FsError::BlockOutOfRange,
            "the offset beyond the append edge was written"
        );
        let mut short_out = [0; SHORT_BUFFER_LEN];
        assert_eq!(
            fs.read_file_block(FILE_SLOT_ONE, 0, &mut short_out)
                .unwrap_err(),
            FsError::BufferTooSmall,
            "the wrong-length read buffer was accepted"
        );
        let mut full_out = [0; WIDE_BLOCK_BYTES];
        assert_eq!(
            fs.read_file_block(FILE_SLOT_ONE, OFFSET_AT_EDGE, &mut full_out)
                .unwrap_err(),
            FsError::BlockOutOfRange,
            "the offset at the read edge was read"
        );
        assert_eq!(
            fs.dir_lookup(NAME_MISSING).unwrap(),
            None,
            "the missing name resolved"
        );
    }
    assert_eq!(backing, baseline, "a typed rejection mutated the backing");
    backing
}

// CEP:WHAT: Fills the packed directory and rejects the next create.
// CEP:WHY: design.md 6.3 directory format: the one-block directory fills exactly and the next insert is the typed DirFull rejection.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: PARAMS_PACKED formatting (a two-entry directory).
// CEP:COST: two creates, one rejection, and two mounts.
// CEP:EVIDENCE: test_resource_exhaustion_bounds_rejected.
// CEP:SECURITY: models the resource-exhaustion boundary.
fn assert_dir_full_rejected() {
    let mut backing = fresh_backing(PARAMS_PACKED);
    {
        let mut fs = mount(&mut backing).unwrap();
        fs.create_file(PACKED_NAMES[0]).unwrap();
        fs.create_file(PACKED_NAMES[1]).unwrap();
        assert_eq!(
            fs.create_file(PACKED_NAMES[2]).unwrap_err(),
            FsError::DirFull,
            "the full directory accepted another entry"
        );
    }
    assert!(
        mount(&mut backing).is_ok(),
        "the rejection left the filesystem unmountable"
    );
}

// CEP:WHAT: Fills the wide inode table and rejects the next create.
// CEP:WHY: design.md 6.3 inode format: the fixed table fills exactly and the next allocation is the typed InodeTableFull rejection.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: PARAMS_WIDE formatting (three file slots beside the root).
// CEP:COST: three creates, one rejection, and two mounts.
// CEP:EVIDENCE: test_resource_exhaustion_bounds_rejected.
// CEP:SECURITY: models the resource-exhaustion boundary.
fn assert_inode_table_full_rejected() {
    let mut backing = fresh_backing(PARAMS_WIDE);
    {
        let mut fs = mount(&mut backing).unwrap();
        for name in WIDE_NAMES.iter().take(WIDE_FILE_SLOTS) {
            fs.create_file(name).unwrap();
        }
        assert_eq!(
            fs.create_file(WIDE_NAMES[WIDE_FILE_SLOTS]).unwrap_err(),
            FsError::InodeTableFull,
            "the full inode table accepted another file"
        );
    }
    assert!(
        mount(&mut backing).is_ok(),
        "the rejection left the filesystem unmountable"
    );
}

// CEP:WHAT: Exhausts the packed data region with contiguous appends and rejects the next append.
// CEP:WHY: design.md 6.3 free-space management: the allocation bitmap empties exactly and the next allocation is the typed BitmapFull rejection.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: PARAMS_PACKED formatting (nine free data blocks).
// CEP:COST: nine journaled appends, one rejection, and two mounts.
// CEP:EVIDENCE: test_resource_exhaustion_bounds_rejected.
// CEP:SECURITY: models the resource-exhaustion boundary.
fn assert_bitmap_full_rejected() {
    let mut backing = fresh_backing(PARAMS_PACKED);
    {
        let mut fs = mount(&mut backing).unwrap();
        let index = fs.create_file(PACKED_NAMES[0]).unwrap();
        for offset in 0..PACKED_FREE_BLOCKS {
            fs.write_file_block(index, offset, &PACKED_BUFFER).unwrap();
        }
        assert_eq!(
            fs.write_file_block(index, PACKED_FREE_BLOCKS, &PACKED_BUFFER)
                .unwrap_err(),
            FsError::BitmapFull,
            "the empty bitmap allocated another block"
        );
    }
    assert!(
        mount(&mut backing).is_ok(),
        "the rejection left the filesystem unmountable"
    );
}

// CEP:WHAT: Fragments two files across interleaved appends until the extent array is exhausted and rejects the next append.
// CEP:WHY: design.md 6.3 file extents: the fixed extent array fills exactly and unrepresentable growth is the typed ExtentFull rejection.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: PARAMS_PACKED formatting (one block stays free past the interleaved allocations).
// CEP:COST: eight journaled appends, one rejection, and two mounts.
// CEP:EVIDENCE: test_resource_exhaustion_bounds_rejected.
// CEP:SECURITY: models the resource-exhaustion boundary.
fn assert_extent_full_rejected() {
    let mut backing = fresh_backing(PARAMS_PACKED);
    {
        let mut fs = mount(&mut backing).unwrap();
        let first = fs.create_file(PACKED_NAMES[0]).unwrap();
        let second = fs.create_file(PACKED_NAMES[1]).unwrap();
        for round in 0..EXTENT_FRAGMENT_ROUNDS {
            fs.write_file_block(first, round, &PACKED_BUFFER).unwrap();
            fs.write_file_block(second, round, &PACKED_BUFFER).unwrap();
        }
        assert_eq!(
            fs.write_file_block(first, EXTENT_FRAGMENT_ROUNDS, &PACKED_BUFFER)
                .unwrap_err(),
            FsError::ExtentFull,
            "the exhausted extent array accepted another fragment"
        );
    }
    assert!(
        mount(&mut backing).is_ok(),
        "the rejection left the filesystem unmountable"
    );
}

// CEP:WHAT: Rejects the double free with byte-identical bitmap and state.
// CEP:WHY: design.md 6.3 free-space management and 6.4 malformed handling: freeing free space is the classic metadata corruption the model must reject transactionally.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: a two-byte bitmap image with four held metadata bits.
// CEP:COST: one allocation and two frees.
// CEP:EVIDENCE: test_bitmap_module_adversarial_rejected.
// CEP:SECURITY: models the malicious caller (TM-2).
fn assert_double_free_rejected() {
    let mut words = [BITMAP_META_BYTE, 0];
    let mut state = BitmapState {
        cursor: 0,
        free_count: BITMAP_FREE,
    };
    let first = bitmap::alloc(&mut words, BITMAP_BITS, &mut state, 0).unwrap();
    bitmap::free(&mut words, BITMAP_BITS, &mut state, first).unwrap();
    let words_frozen = words;
    let state_frozen = state;
    assert_eq!(
        bitmap::free(&mut words, BITMAP_BITS, &mut state, first).unwrap_err(),
        FsError::DoubleFree,
        "the second free of the bit was not typed"
    );
    assert_eq!(
        words, words_frozen,
        "the rejected double free mutated the bitmap"
    );
    assert_eq!(
        state, state_frozen,
        "the rejected double free mutated the allocator state"
    );
}

// CEP:WHAT: Rejects out-of-range bitmap probes and frees.
// CEP:WHY: design.md 6.4 malformed-filesystem handling: untrusted block indices fail closed with the typed BlockOutOfRange rejection.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: a valid bitmap image.
// CEP:COST: O(1) probes.
// CEP:EVIDENCE: test_bitmap_module_adversarial_rejected.
// CEP:SECURITY: models the malicious caller (TM-2).
fn assert_bitmap_bounds_rejected() {
    let mut words = [BITMAP_META_BYTE, 0];
    let mut state = BitmapState {
        cursor: 0,
        free_count: BITMAP_FREE,
    };
    assert_eq!(
        bitmap::test(&words, BITMAP_BITS, BITMAP_BITS).unwrap_err(),
        FsError::BlockOutOfRange,
        "the probe at the bit count was not typed"
    );
    assert_eq!(
        bitmap::free(&mut words, BITMAP_BITS, &mut state, BITMAP_BITS).unwrap_err(),
        FsError::BlockOutOfRange,
        "the free at the bit count was not typed"
    );
    assert!(
        bitmap::test(&words, BITMAP_BITS, BITMAP_META_PROBE_BIT).unwrap(),
        "the in-range probe of a set bit failed"
    );
}

// CEP:WHAT: Rejects forged bitmap images: a set tail bit, a clear metadata bit, and a short words slice.
// CEP:WHY: design.md 6.4 malformed-filesystem handling: the mount bitmap validation fails closed on every forged pattern (threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: single-byte and two-byte forged images.
// CEP:COST: O(bits) validation per arm.
// CEP:EVIDENCE: test_bitmap_module_adversarial_rejected.
// CEP:SECURITY: models the malicious device (TM-1).
fn assert_forged_bitmap_rejected() {
    assert_eq!(
        bitmap::validate(
            &[BITMAP_META_BYTE, 0, FORGED_TAIL_BYTE],
            BITMAP_BITS,
            BITMAP_META_BITS
        )
        .unwrap_err(),
        FsError::GeometryInconsistent,
        "the set tail bit was accepted"
    );
    assert_eq!(
        bitmap::validate(&[BITMAP_CLEAR_META_BYTE, 0], BITMAP_BITS, BITMAP_META_BITS).unwrap_err(),
        FsError::GeometryInconsistent,
        "the clear metadata bit was accepted"
    );
    assert_eq!(
        bitmap::validate(&[BITMAP_META_BYTE], BITMAP_BITS, BITMAP_META_BITS).unwrap_err(),
        FsError::BufferTooSmall,
        "the short words slice was accepted"
    );
    assert_eq!(
        bitmap::validate(&[BITMAP_META_BYTE, 0], BITMAP_BITS, BITMAP_META_BITS).unwrap(),
        BITMAP_FREE,
        "the valid image miscounted the free blocks"
    );
}

// CEP:WHAT: Proves allocation distinctness and hands the state to the exhaustion drain.
// CEP:WHY: design.md 6.3 free-space management: distinct blocks and exact accounting are the allocator contract; the drain witness lives in assert_alloc_exhausted_exact.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: a two-byte bitmap with twelve free data bits.
// CEP:COST: two allocations plus the bounded drain.
// CEP:EVIDENCE: test_bitmap_module_adversarial_rejected.
// CEP:SECURITY: models the adversarial allocation sequence.
fn assert_alloc_distinct_and_conserved() {
    let mut words = [BITMAP_META_BYTE, 0];
    let mut state = BitmapState {
        cursor: 0,
        free_count: BITMAP_FREE,
    };
    let first = bitmap::alloc(&mut words, BITMAP_BITS, &mut state, 0).unwrap();
    let second = bitmap::alloc(&mut words, BITMAP_BITS, &mut state, 0).unwrap();
    assert_ne!(first, second, "the allocator returned the same bit twice");
    assert_alloc_exhausted_exact(&mut words, &mut state);
}

// CEP:WHAT: Drains the allocator to exhaustion with the stored cursor as the hint and asserts the exact free-count floor.
// CEP:WHY: design.md 6.3 free-space management: exact exhaustion (the empty bitmap allocates nothing) is the second half of the conservation witness.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: the two-byte bitmap of the distinctness witness with its surviving state.
// CEP:COST: twelve bounded allocations.
// CEP:EVIDENCE: test_bitmap_module_adversarial_rejected.
// CEP:SECURITY: models the adversarial allocation sequence.
fn assert_alloc_exhausted_exact(words: &mut [u8], state: &mut BitmapState) {
    for _ in 0..BITMAP_ROUNDS {
        let hint = state.cursor;
        if state.free_count > 0 {
            bitmap::alloc(words, BITMAP_BITS, state, hint).unwrap();
        } else {
            assert!(
                bitmap::alloc(words, BITMAP_BITS, state, hint).is_none(),
                "the empty bitmap allocated a bit"
            );
        }
    }
    assert_eq!(
        state.free_count, 0,
        "the bounded exhaustion did not drain the free count"
    );
}

#[test]
// CEP:WHAT: Pins the crash-before-commit scenario: the partial trailing transaction is discarded, the data area is untouched, and recovery is idempotent.
// CEP:WHY: design.md 6.3 crash recovery: a crash before the COMMIT marker leaves the backing's data area untouched (the crash point contract).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: PARAMS_FORGED with a hand-appended partial transaction.
// CEP:COST: one journal append pass and three mounts.
// CEP:EVIDENCE: cargo test -p civ-fs.
// CEP:SECURITY: adversarial (the crash adversary at the documented crash point).
fn test_partial_journal_crash_discarded() {
    let discarded = assert_journal_crash_recovery(false);
    assert_eq!(
        discarded, ZERO_BLOCK,
        "the discarded transaction's payload reached the data area"
    );
}

#[test]
// CEP:WHAT: Pins the crash-after-commit scenario: the committed writes replay exactly into the data area and recovery is idempotent (the durable-write happy path).
// CEP:WHY: design.md 6.3 transaction semantics and metadata ordering: the COMMIT marker is the durability point.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: PARAMS_FORGED with a hand-appended committed transaction.
// CEP:COST: one journal append pass and three mounts.
// CEP:EVIDENCE: cargo test -p civ-fs.
// CEP:SECURITY: middle scenario (the durable happy path embedded in the crash matrix).
fn test_committed_journal_crash_replayed() {
    let replayed = assert_journal_crash_recovery(true);
    assert_eq!(
        replayed, CRASH_PAYLOAD,
        "the committed payload was not durable across the crash"
    );
    assert_ne!(replayed, ZERO_BLOCK, "the replay wrote nothing");
}

#[test]
// CEP:WHAT: Pins the transactional-rejection matrix of the mutation core with a byte-identical backing.
// CEP:WHY: design.md 6.3 transaction semantics: every mutation-boundary rejection is typed and transactional (threat model TM-2).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: PARAMS_WIDE with one created file and one appended block.
// CEP:COST: two mounts and eleven calls.
// CEP:EVIDENCE: cargo test -p civ-fs.
// CEP:SECURITY: adversarial-dominant (malicious caller arguments).
fn test_mutation_rejections_transactional() {
    let mut surviving = assert_transactional_rejections();
    assert!(
        mount(&mut surviving).is_ok(),
        "the rejected mutations left the filesystem unmountable"
    );
}

#[test]
// CEP:WHAT: Pins the resource-exhaustion bounds: DirFull, InodeTableFull, BitmapFull, and ExtentFull with the filesystem still mountable.
// CEP:WHY: design.md 6.3 free-space management, inode format, directory format, and file extents: every fixed resource fills exactly and rejects the next request.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: the packed and wide geometries.
// CEP:COST: twenty journaled mutations and four mounts.
// CEP:EVIDENCE: cargo test -p civ-fs.
// CEP:SECURITY: adversarial (resource-exhaustion boundaries).
fn test_resource_exhaustion_bounds_rejected() {
    assert_dir_full_rejected();
    assert_inode_table_full_rejected();
    assert_bitmap_full_rejected();
    assert_extent_full_rejected();
}

#[test]
// CEP:WHAT: Pins the direct bitmap module rejections and conservation: double free, out-of-range probes, forged images, and distinct allocation to exhaustion.
// CEP:WHY: design.md 6.3 allocation bitmap and 6.4 malformed handling: the allocator and its validation fail closed with exact accounting.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the test run.
// CEP:ASSUMES: two-byte bitmap images.
// CEP:COST: bounded allocation runs.
// CEP:EVIDENCE: cargo test -p civ-fs.
// CEP:SECURITY: adversarial-dominant (malicious indices and forged bit images).
fn test_bitmap_module_adversarial_rejected() {
    assert_double_free_rejected();
    assert_bitmap_bounds_rejected();
    assert_forged_bitmap_rejected();
    assert_alloc_distinct_and_conserved();
}
