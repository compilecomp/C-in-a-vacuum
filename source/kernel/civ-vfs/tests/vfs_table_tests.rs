// CEP:FILE: source/kernel/civ-vfs/tests/vfs_table_tests.rs
// CEP:WHAT: Adversarial-dominant test matrix for the VFS authority tables and gates: stale and forged descriptor handles with transactionality and reuse generations, mount insertion isolation and capacity with the uncovered-path arm, longest-prefix lookup exactness, mount flag gating order, the permission default-deny matrix with masked truncation, and the unforgeable capability requirement with the capability-missing denial.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 6.2, 6.4, and 9.1 make the descriptor integrity, mount isolation, namespace determinism, and deny-by-default permission decisions the properties the syscall file layer must see pinned before it trusts the table and gate surfaces, and the closed error taxonomy demands every table-layer arm asserted at least once.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target with test-only std allocation for the parsed prefixes; the code under test allocates nothing and holds no hardware.
// CEP:COST: offline test execution; CC-class evidence generation, runtime cost irrelevant.
// CEP:EVIDENCE: cargo test -p civ-vfs output.
// CEP:SECURITY: Scenarios model the threat-model adversaries: TM-2 arbitrary mount requests, permission requests, and mode bits; TM-3 arbitrary descriptor handle values including forged tags, out-of-range indices, and stale generations.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-vfs MountTable, FdTable, MountFlags gate, permission gate
// CEP:TEST-QUOTA: 10 scenarios per change (six here, four in tests/vfs_tests.rs); Kani bounded proofs per proofs.rs (5 harnesses)
// CEP:TEST-DISTRIBUTION: 9 worst-case/adversarial (90%), 1 middle (10%) across the two files; happy paths embedded in the adversarial scenarios (root coexistence, read-on-read-only, mode-and-capability grants, descriptor reuse)
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-vfs output

//! Adversarial tests for the CIV virtual filesystem mount table,
//! descriptor table, and permission gate. The path grammar and
//! resolver matrices live in `tests/vfs_tests.rs`.

use civ_vfs::fd::{
    FdHandle, FdTable, OpenMode, FD_TABLE_MAX, FD_TAG_SHIFT, OPEN_READ_BIT, OPEN_WRITE_BIT,
};
use civ_vfs::mount::{MountFlags, MountTable};
use civ_vfs::path::{ParsedPath, PATH_SEPARATOR};
use civ_vfs::perm::{
    check_access, check_mount_flags, check_open, required_capability, AccessKind, CapabilityClass,
    CapabilitySet, ModeBits, PrincipalClass, CAP_FS_READ_BIT, MODE_PERMISSION_MASK,
};
use civ_vfs::VfsError;

// Node index constants of the mount scenarios (store-free: only the
// insertion bound and the root indices matter here).
const NODE_ROOT: u32 = 0;
const NODE_A: u32 = 1;
const NODE_B: u32 = 2;
const NODE_TAIL: u32 = 4;
const NODE_COUNT: usize = 5;
// An index beyond the scenario store, standing in for a dangling mount root.
const FORGED_INDEX: u32 = 99;

// Scenario mode bits.
const MODE_NONE: u16 = 0;
const MODE_DIR_FULL: u16 = 0o777;
const MODE_OWNER_RW: u16 = 0o600;
const MODE_WITH_JUNK: u16 = 0o7777;
// Bits above the modeled capability classes, masked at construction.
const CAP_UNMODELED_BITS: u8 = 0xFF;
// Bits above the two modeled mount flags, masked at construction.
const MOUNT_UNMODELED_BITS: u8 = 0b100;

// Descriptor encodings.
const TABLE_INDEX_ZERO: u32 = 0;
const OUT_OF_TABLE_INDEX: u32 = FD_TABLE_MAX as u32;
const VACANT_GENERATION: u16 = 0;
const WRONG_GENERATION: u16 = 1;
const REOPEN_GENERATION: u16 = 1;
const TAG_BIT: u64 = 1;

// Mount identifiers in insertion order of the namespace table.
const MOUNT_ROOT_ID: u32 = 1;
const MOUNT_DIR_ID: u32 = 2;
const MOUNT_FILE_ID: u32 = 3;
const MOUNT_DIR_DEPTH: usize = 1;
const ROOT_DEPTH: usize = 0;
const SUB_COMPONENTS_DEEP: usize = 2;
const SUB_COMPONENTS_SHALLOW: usize = 1;
const SUB_COMPONENTS_NONE: usize = 0;

// Mount table fill letters: the root plus the letters up to the last fill one occupy every slot.
const FILL_FIRST_LETTER: u8 = b'a';
const FILL_LAST_LETTER: u8 = b'g';

/// Parses a scenario path, failing the run on a grammar surprise.
// CEP:WHAT: Parses scenario prefixes with the fail-loud test-side expect.
// CEP:WHY: Scenario setup must not conflate a grammar defect with the arm under assertion; the expect marks the split.
// CEP:STATUS: complete
// CEP:FAILURE: Aborts the cargo test run if a scenario path violates the grammar.
// CEP:ASSUMES: Every byte string handed here is grammar-legal by construction.
// CEP:COST: O(path length) per call; test-side only.
// CEP:EVIDENCE: cargo test -p civ-vfs suite setup.
fn prefix(path: &[u8]) -> ParsedPath {
    ParsedPath::parse(path).expect("scenario prefixes are grammar-legal")
}

/// Builds the namespace table of the lookup scenario: root, branch, and plain mounts.
// CEP:WHAT: Builds the three-mount table with distinct non-root prefixes.
// CEP:WHY: The longest-prefix contest needs the universal root mount plus two disjoint one-component mounts; insertion order fixes the identifiers the exactness assertions compare.
// CEP:STATUS: complete
// CEP:FAILURE: Aborts the cargo test run if any prefix fails the grammar or the isolation rule.
// CEP:ASSUMES: The prefixes are pairwise non-nesting by construction.
// CEP:COST: O(table size) per call; test-side only.
// CEP:EVIDENCE: test_mount_lookup_selects_longest_prefix_exactly.
fn namespace_table(node_count: usize) -> MountTable {
    let mut table = MountTable::new();
    assert!(table
        .insert(&prefix(b"/"), NODE_ROOT, node_count, MountFlags::empty())
        .is_ok());
    assert!(table
        .insert(&prefix(b"/dir"), NODE_A, node_count, MountFlags::empty())
        .is_ok());
    assert!(table
        .insert(&prefix(b"/file"), NODE_B, node_count, MountFlags::empty())
        .is_ok());
    table
}

/// Fills the mount table to capacity: the root mount plus one mount per fill letter.
// CEP:WHAT: Inserts every mount of the capacity scenario in slot order.
// CEP:WHY: The MountTableFull arm needs a full table; the one-letter prefixes are pairwise non-nesting so only the capacity arm can fire on the next insert.
// CEP:STATUS: complete
// CEP:FAILURE: Aborts the cargo test run if any fill insert rejects.
// CEP:ASSUMES: The fill letters cover exactly the slots left after the root mount.
// CEP:COST: O(table capacity) per call; test-side only.
// CEP:EVIDENCE: test_mount_insertion_rejects_nesting_and_bad_roots.
fn fill_mounts(table: &mut MountTable, node_count: usize) {
    table
        .insert(&prefix(b"/"), NODE_ROOT, node_count, MountFlags::empty())
        .expect("the root mount is insertable");
    for letter in FILL_FIRST_LETTER..=FILL_LAST_LETTER {
        let prefix = ParsedPath::parse(&[PATH_SEPARATOR, letter])
            .expect("one-letter prefixes are grammar-legal");
        table
            .insert(&prefix, NODE_ROOT, node_count, MountFlags::empty())
            .expect("distinct one-letter prefixes do not nest");
    }
}

#[test]
// CEP:WHAT: Fails closed on forged handles (nonzero tag bits and out-of-range indices) and stale handles (vacant slots and generation mismatches) without mutating the table, enforces the descriptor capacity, and pins the reuse generation advance with the display strings of the descriptor and permission layers.
// CEP:WHY: Descriptor handles are unforgeable-by-guessing tokens (TM-3, design.md 6.2): every u64 that is not the exact live handle must reject with a typed arm and zero side effects, and vacancy must advance the generation so reuse cannot alias a stale handle.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the scenario.
// CEP:ASSUMES: Host test target; the state witness comparison covers the whole table.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-vfs test_fd_forge_and_stale_handles_fail_closed.
fn test_fd_forge_and_stale_handles_fail_closed() {
    assert_forged_tag_and_index_rejected();
    assert_vacant_and_stale_generation_rejected();
    assert_close_advances_generation_and_reuse();
    assert_table_capacity_enforced();
    assert_fd_display_strings();
}

#[test]
// CEP:WHAT: Rejects relative prefixes and out-of-store mount roots, every prefix-nesting direction (equal, ancestor, descendant) and the duplicate root, fills the table to capacity, fails closed on uncovered paths, and pins the mount layer's display strings; embeds the root-coexistence happy path.
// CEP:WHY: Mount requests are untrusted (TM-2, design.md 6.4 mount isolation): the insertion gate must keep the longest-prefix winner unambiguous, the namespace covered by exactly the declared mounts, and the table unchanged on every rejection.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the scenario.
// CEP:ASSUMES: Host test target; the store length is the scenario constant.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-vfs test_mount_insertion_rejects_nesting_and_bad_roots.
fn test_mount_insertion_rejects_nesting_and_bad_roots() {
    assert_relative_prefix_and_missing_root_rejected();
    assert_prefix_nesting_rejected_every_direction();
    assert_root_mount_coexists_with_non_root();
    assert_mount_table_capacity_enforced();
    assert_uncovered_path_fails_closed();
    assert_mount_display_strings();
}

#[test]
// CEP:WHAT: Selects exactly the longest matching prefix: the deeper mount wins with the exact identifier, subpath offset, subpath count, and prefix value; the exact prefix hit yields a zero-length subpath; the root mount covers everything else; relative paths reject.
// CEP:WHY: design.md 6.2's namespace manager contract: the path-to-mount mapping is deterministic and single-valued, so resolution starts from exactly one mount every time.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the scenario.
// CEP:ASSUMES: Host test target; the namespace table's insertion order fixes the identifiers.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-vfs test_mount_lookup_selects_longest_prefix_exactly.
fn test_mount_lookup_selects_longest_prefix_exactly() {
    let table = namespace_table(NODE_COUNT);
    assert_longest_prefix_selections(&table);
    assert_root_fallback_and_relative_rejection(&table);
}

#[test]
// CEP:WHAT: Rejects write opens on read-only mounts and execute opens on no-exec mounts, pins the flag gate's precedence over the permission gates, the unnamed-bit truncation, and the two mount-flag display strings; embeds the read-on-read-only happy path.
// CEP:WHY: design.md 6.4 mount isolation: the flags gate writes and execution independently of the mode bits, and the composite gate must apply the namespace authority before the principal checks.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the scenario.
// CEP:ASSUMES: Host test target; mode and capability inputs are the scenario constants.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-vfs test_mount_flags_reject_write_and_exec.
fn test_mount_flags_reject_write_and_exec() {
    assert_eq!(
        check_mount_flags(MountFlags::read_only(), OpenMode::write()).unwrap_err(),
        VfsError::ReadOnlyMount
    );
    assert_eq!(
        check_mount_flags(MountFlags::no_exec(), OpenMode::execute()).unwrap_err(),
        VfsError::NoExecMount
    );
    assert!(check_mount_flags(MountFlags::read_only(), OpenMode::read()).is_ok());
    assert!(check_mount_flags(
        MountFlags::from_bits(MOUNT_UNMODELED_BITS),
        OpenMode::write()
    )
    .is_ok());
    assert_eq!(
        check_open(
            ModeBits::from_raw(MODE_OWNER_RW),
            PrincipalClass::Owner,
            OpenMode::write(),
            CapabilitySet::empty(),
            MountFlags::read_only()
        )
        .unwrap_err(),
        VfsError::ReadOnlyMount
    );
    assert_eq!(
        check_open(
            ModeBits::from_raw(MODE_NONE),
            PrincipalClass::Other,
            OpenMode::execute(),
            CapabilitySet::all(),
            MountFlags::no_exec()
        )
        .unwrap_err(),
        VfsError::NoExecMount
    );
    assert_eq!(VfsError::ReadOnlyMount.to_string(), "mount is read-only");
    assert_eq!(VfsError::NoExecMount.to_string(), "mount forbids execution");
}

#[test]
// CEP:WHAT: Denies every mode-bit rejection class (zero mode, missing kind bit per class triple) across the principal classes with the capability side held granting, and pins the mode-mask truncation; embeds the both-gates-pass happy grant.
// CEP:WHY: design.md 6.4 file permissions: the gate is deny-by-default over the caller's principal class triple, and nothing presented can widen the mode bits (TM-2).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the scenario.
// CEP:ASSUMES: Host test target; the principal class arrives classified (the CEP-137 integration boundary).
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-vfs test_permission_gate_default_deny.
fn test_permission_gate_default_deny() {
    assert_mode_denial_across_classes_and_kinds();
    assert_masked_truncation_pinned();
}

#[test]
// CEP:WHAT: Derives the required capability class from the access kind alone, denies grants whose presented set misses the required class (empty set and wrong-class set) with the exact arm, and composes the composite open gate's per-kind aggregation; embeds the mode-and-capability happy grant.
// CEP:WHY: design.md 9.1 capability validation: the requirement is derived from the operation kind, never presented by the caller (TM-2), so a forged capability set cannot lower what an operation requires.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the scenario.
// CEP:ASSUMES: Host test target; the presented set arrives from the capability integration (the CEP-136 boundary).
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-vfs test_capability_requirement_cannot_be_forged.
fn test_capability_requirement_cannot_be_forged() {
    assert_capability_requirement_derived_from_kind();
    assert_capability_missing_denial_and_grant();
}

/// Asserts forged tag and index handles reject without mutation.
// CEP:WHAT: Pins the two structural forgery arms and the transactional no-mutation property.
// CEP:WHY: A nonzero tag or an out-of-range index is detectable before any state read (TM-3); the rejection must leave the table byte-identical.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; the state witness comparison covers the whole table.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_fd_forge_and_stale_handles_fail_closed.
fn assert_forged_tag_and_index_rejected() {
    let mut table = FdTable::new();
    let live = table
        .open(NODE_TAIL, OpenMode::read())
        .expect("a fresh table has a free slot");
    let before = table.state();
    assert_eq!(live.index(), TABLE_INDEX_ZERO);
    assert_eq!(
        table
            .close(FdHandle::from_raw(TAG_BIT << FD_TAG_SHIFT))
            .unwrap_err(),
        VfsError::FdForged
    );
    assert_eq!(
        table
            .close(FdHandle::pack(OUT_OF_TABLE_INDEX, VACANT_GENERATION))
            .unwrap_err(),
        VfsError::FdForged
    );
    assert_eq!(table.state(), before);
}

/// Asserts vacant slots and generation mismatches reject as stale.
// CEP:WHAT: Pins the vacant-slot arm and the generation-mismatch arm of a live slot.
// CEP:WHY: A handle naming a vacant slot or a superseded generation carries no authority (TM-3); both must fail closed as stale.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_fd_forge_and_stale_handles_fail_closed.
fn assert_vacant_and_stale_generation_rejected() {
    let mut table = FdTable::new();
    assert_eq!(
        table
            .lookup(FdHandle::pack(TABLE_INDEX_ZERO, VACANT_GENERATION))
            .unwrap_err(),
        VfsError::FdStale
    );
    let handle = table
        .open(NODE_TAIL, OpenMode::read())
        .expect("a fresh table has a free slot");
    assert_eq!(
        table
            .lookup(FdHandle::pack(handle.index(), WRONG_GENERATION))
            .unwrap_err(),
        VfsError::FdStale
    );
}

/// Asserts the close-reopen generation advance and handle isolation.
// CEP:WHAT: Pins the stale-after-close arm, the reuse generation, the reopened handle's exact contents, and the pre-close handle's continued staleness.
// CEP:WHY: Vacancy-advancing generations are what make descriptor reuse safe (TM-3): the old handle must never alias the new occupant.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_fd_forge_and_stale_handles_fail_closed.
fn assert_close_advances_generation_and_reuse() {
    let mut table = FdTable::new();
    let live = table
        .open(NODE_TAIL, OpenMode::read())
        .expect("a fresh table has a free slot");
    assert!(table.close(live).is_ok());
    assert_eq!(table.lookup(live).unwrap_err(), VfsError::FdStale);
    let reopened = table
        .open(NODE_TAIL, OpenMode::write())
        .expect("the vacated slot is reusable");
    assert_eq!(reopened.generation(), REOPEN_GENERATION);
    assert_eq!(
        table
            .lookup(reopened)
            .expect("the reopened handle is live")
            .node,
        NODE_TAIL
    );
    assert_eq!(table.lookup(live).unwrap_err(), VfsError::FdStale);
}

/// Asserts the descriptor table capacity arm.
// CEP:WHAT: Pins the FdTableFull arm after filling every slot.
// CEP:WHY: The fixed slot array is the descriptor bound; the over-capacity open must fail closed with the typed arm.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_fd_forge_and_stale_handles_fail_closed.
fn assert_table_capacity_enforced() {
    let mut table = FdTable::new();
    for _ in 0..FD_TABLE_MAX {
        table
            .open(NODE_TAIL, OpenMode::read())
            .expect("every slot of a fresh table fits one descriptor");
    }
    assert_eq!(
        table.open(NODE_TAIL, OpenMode::read()).unwrap_err(),
        VfsError::FdTableFull
    );
}

/// Asserts the display strings of the descriptor and permission layers.
// CEP:WHAT: Pins the fixed diagnostics of the descriptor arms and the two permission arms.
// CEP:WHY: Kernel diagnostics are fixed strings by contract (design.md CIV-REQ-009); the strings must not drift with refactors.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_fd_forge_and_stale_handles_fail_closed.
fn assert_fd_display_strings() {
    assert_eq!(
        VfsError::FdTableFull.to_string(),
        "file-descriptor table has no free slot"
    );
    assert_eq!(
        VfsError::FdForged.to_string(),
        "file-descriptor handle is structurally invalid"
    );
    assert_eq!(
        VfsError::FdStale.to_string(),
        "file-descriptor handle is stale"
    );
    assert_eq!(
        VfsError::PermissionDenied.to_string(),
        "mode bits deny the access"
    );
    assert_eq!(
        VfsError::CapabilityMissing.to_string(),
        "required capability class not presented"
    );
}

/// Asserts the relative prefix and out-of-store root rejections.
// CEP:WHAT: Pins the NotAbsolute arm of insertion and lookup and the MountRootMissing arm.
// CEP:WHY: Mount requests are untrusted (TM-2): relative prefixes never touch the namespace and a dangling root never enters the table.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_mount_insertion_rejects_nesting_and_bad_roots.
fn assert_relative_prefix_and_missing_root_rejected() {
    let mut table = MountTable::new();
    assert_eq!(
        table
            .insert(&prefix(b"a"), NODE_ROOT, NODE_COUNT, MountFlags::empty())
            .unwrap_err(),
        VfsError::NotAbsolute
    );
    assert_eq!(
        table
            .insert(&prefix(b"/"), FORGED_INDEX, NODE_COUNT, MountFlags::empty())
            .unwrap_err(),
        VfsError::MountRootMissing
    );
    assert_eq!(
        table.lookup(&prefix(b"a")).unwrap_err(),
        VfsError::NotAbsolute
    );
}

/// Asserts every prefix-nesting direction rejects.
// CEP:WHAT: Pins the equal, descendant, and ancestor nesting arms of insertion.
// CEP:WHY: Comparable prefixes would make the longest-prefix winner ambiguous or shadowed (design.md 6.4 mount isolation); every direction must reject.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; the two tables isolate the ancestor direction from the others.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_mount_insertion_rejects_nesting_and_bad_roots.
fn assert_prefix_nesting_rejected_every_direction() {
    let mut table = MountTable::new();
    assert!(table
        .insert(&prefix(b"/a"), NODE_ROOT, NODE_COUNT, MountFlags::empty())
        .is_ok());
    assert_eq!(
        table
            .insert(&prefix(b"/a"), NODE_ROOT, NODE_COUNT, MountFlags::empty())
            .unwrap_err(),
        VfsError::MountNested
    );
    assert_eq!(
        table
            .insert(&prefix(b"/a/b"), NODE_ROOT, NODE_COUNT, MountFlags::empty())
            .unwrap_err(),
        VfsError::MountNested
    );
    let mut deep = MountTable::new();
    assert!(deep
        .insert(&prefix(b"/a/b"), NODE_ROOT, NODE_COUNT, MountFlags::empty())
        .is_ok());
    assert_eq!(
        deep.insert(&prefix(b"/a"), NODE_ROOT, NODE_COUNT, MountFlags::empty())
            .unwrap_err(),
        VfsError::MountNested
    );
}

/// Asserts the pure root mount coexists with non-root prefixes.
// CEP:WHAT: Pins the namespace-cover rule and the duplicate-root rejection.
// CEP:WHY: The root mount is the universal fallback the longest-prefix rule requires, so it must coexist with every non-root prefix while a second root is a duplicate.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_mount_insertion_rejects_nesting_and_bad_roots.
fn assert_root_mount_coexists_with_non_root() {
    let mut table = MountTable::new();
    assert!(table
        .insert(&prefix(b"/a"), NODE_ROOT, NODE_COUNT, MountFlags::empty())
        .is_ok());
    assert!(table
        .insert(&prefix(b"/"), NODE_ROOT, NODE_COUNT, MountFlags::empty())
        .is_ok());
    assert!(table
        .insert(&prefix(b"/b"), NODE_ROOT, NODE_COUNT, MountFlags::empty())
        .is_ok());
    assert_eq!(
        table
            .insert(&prefix(b"/"), NODE_ROOT, NODE_COUNT, MountFlags::empty())
            .unwrap_err(),
        VfsError::MountNested
    );
}

/// Asserts the mount table capacity arm.
// CEP:WHAT: Pins the MountTableFull arm after filling every slot.
// CEP:WHY: The fixed entry array is the namespace bound; the over-capacity insert must fail closed with the typed arm.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; the fill prefixes are pairwise non-nesting.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_mount_insertion_rejects_nesting_and_bad_roots.
fn assert_mount_table_capacity_enforced() {
    let mut table = MountTable::new();
    fill_mounts(&mut table, NODE_COUNT);
    assert_eq!(
        table
            .insert(&prefix(b"/h"), NODE_ROOT, NODE_COUNT, MountFlags::empty())
            .unwrap_err(),
        VfsError::MountTableFull
    );
}

/// Asserts uncovered paths fail closed.
// CEP:WHAT: Pins the NoSuchMount arm of a table without the root mount.
// CEP:WHY: A path no prefix covers must fail closed rather than fall through to a default mount (TM-2).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_mount_insertion_rejects_nesting_and_bad_roots.
fn assert_uncovered_path_fails_closed() {
    let mut table = MountTable::new();
    assert!(table
        .insert(&prefix(b"/dir"), NODE_A, NODE_COUNT, MountFlags::empty())
        .is_ok());
    assert_eq!(
        table.lookup(&prefix(b"/zz")).unwrap_err(),
        VfsError::NoSuchMount
    );
}

/// Asserts the display strings of the mount layer.
// CEP:WHAT: Pins the fixed diagnostics of the mount insertion, lookup, and isolation arms.
// CEP:WHY: Kernel diagnostics are fixed strings by contract (design.md CIV-REQ-009); the strings must not drift with refactors.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_mount_insertion_rejects_nesting_and_bad_roots.
fn assert_mount_display_strings() {
    assert_eq!(
        VfsError::MountTableFull.to_string(),
        "mount table has no free slot"
    );
    assert_eq!(
        VfsError::MountNested.to_string(),
        "mount prefix nests with an existing mount"
    );
    assert_eq!(
        VfsError::MountRootMissing.to_string(),
        "mount root node is outside the node store"
    );
    assert_eq!(
        VfsError::NoSuchMount.to_string(),
        "no mount covers the path"
    );
    assert_eq!(
        VfsError::MountEscape.to_string(),
        "path escapes the mount root barrier"
    );
    assert_eq!(
        VfsError::NotAbsolute.to_string(),
        "operation requires an absolute path"
    );
}

/// Asserts the deepest and exact prefix selections of the lookup.
// CEP:WHAT: Pins the winning identifier, subpath offset, subpath count, and prefix value for the deep and exact hits.
// CEP:WHY: The longest-prefix rule is exact: the deeper mount wins with the exact residual offset, and an exact prefix hit yields the empty subpath.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; the namespace table's insertion order fixes the identifiers.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_mount_lookup_selects_longest_prefix_exactly.
fn assert_longest_prefix_selections(table: &MountTable) {
    let found = table
        .lookup(&prefix(b"/dir/leaf/tail"))
        .expect("the deeper mount covers the path");
    assert_eq!(found.mount.id().as_u32(), MOUNT_DIR_ID);
    assert_eq!(found.sub_offset, MOUNT_DIR_DEPTH);
    assert_eq!(found.sub_count, SUB_COMPONENTS_DEEP);
    assert_eq!(found.mount.prefix(), &prefix(b"/dir"));
    let exact = table
        .lookup(&prefix(b"/file"))
        .expect("the exact prefix mount covers its own path");
    assert_eq!(exact.mount.id().as_u32(), MOUNT_FILE_ID);
    assert_eq!(exact.sub_count, SUB_COMPONENTS_NONE);
}

/// Asserts the root fallback and the relative rejection of the lookup.
// CEP:WHAT: Pins the root mount's universal coverage with the zero offset and the NotAbsolute arm.
// CEP:WHY: The pure root is the namespace cover that loses every contest against a longer match and never covers a relative path.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_mount_lookup_selects_longest_prefix_exactly.
fn assert_root_fallback_and_relative_rejection(table: &MountTable) {
    let found = table
        .lookup(&prefix(b"/zz"))
        .expect("the root mount covers every absolute path");
    assert_eq!(found.mount.id().as_u32(), MOUNT_ROOT_ID);
    assert_eq!(found.sub_offset, ROOT_DEPTH);
    assert_eq!(found.sub_count, SUB_COMPONENTS_SHALLOW);
    assert_eq!(
        table.lookup(&prefix(b"dir")).unwrap_err(),
        VfsError::NotAbsolute
    );
}

/// Asserts the mode-bit denial matrix across the principal classes.
// CEP:WHAT: Pins the zero-mode and missing-kind-bit denials for every principal class with the capability side held granting.
// CEP:WHY: The gate is deny-by-default over the class triple (design.md 6.4): no capability presentation can rescue a mode denial.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; the principal class arrives classified.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_permission_gate_default_deny.
fn assert_mode_denial_across_classes_and_kinds() {
    assert_eq!(
        check_access(
            ModeBits::from_raw(MODE_NONE),
            PrincipalClass::Owner,
            AccessKind::Read,
            CapabilitySet::all()
        )
        .unwrap_err(),
        VfsError::PermissionDenied
    );
    assert_eq!(
        check_access(
            ModeBits::from_raw(MODE_OWNER_RW),
            PrincipalClass::Owner,
            AccessKind::Execute,
            CapabilitySet::all()
        )
        .unwrap_err(),
        VfsError::PermissionDenied
    );
    assert_eq!(
        check_access(
            ModeBits::from_raw(MODE_OWNER_RW),
            PrincipalClass::Group,
            AccessKind::Read,
            CapabilitySet::all()
        )
        .unwrap_err(),
        VfsError::PermissionDenied
    );
    assert_eq!(
        check_access(
            ModeBits::from_raw(MODE_OWNER_RW),
            PrincipalClass::Other,
            AccessKind::Write,
            CapabilitySet::all()
        )
        .unwrap_err(),
        VfsError::PermissionDenied
    );
    assert!(check_access(
        ModeBits::from_raw(MODE_DIR_FULL),
        PrincipalClass::Other,
        AccessKind::Read,
        CapabilitySet::all()
    )
    .is_ok());
}

/// Asserts the mode and capability masks drop unmodeled bits.
// CEP:WHAT: Pins the documented truncation of the mode bits and the capability set.
// CEP:WHY: Bits above the modeled masks are future extensions, not caller intent; the truncation is the documented contract (design.md 0.3).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_permission_gate_default_deny.
fn assert_masked_truncation_pinned() {
    assert_eq!(
        ModeBits::from_raw(MODE_WITH_JUNK).as_raw(),
        MODE_PERMISSION_MASK
    );
    assert!(
        !ModeBits::from_raw(MODE_OWNER_RW).class_allows(PrincipalClass::Group, AccessKind::Read)
    );
    assert!(
        ModeBits::from_raw(MODE_DIR_FULL).class_allows(PrincipalClass::Other, AccessKind::Execute)
    );
    assert_eq!(
        CapabilitySet::from_bits(CAP_UNMODELED_BITS),
        CapabilitySet::all()
    );
}

/// Asserts the capability requirement is derived from the kind alone.
// CEP:WHAT: Pins the kind-to-class mapping and the empty set's inability to satisfy any requirement.
// CEP:WHY: The requirement must never be presented by the caller (TM-2, design.md 9.1); the mapping is total and closed.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_capability_requirement_cannot_be_forged.
fn assert_capability_requirement_derived_from_kind() {
    assert_eq!(
        required_capability(AccessKind::Read),
        CapabilityClass::FsRead
    );
    assert_eq!(
        required_capability(AccessKind::Write),
        CapabilityClass::FsWrite
    );
    assert_eq!(
        required_capability(AccessKind::Execute),
        CapabilityClass::FsExecute
    );
    assert!(!CapabilitySet::empty().contains(required_capability(AccessKind::Read)));
}

/// Asserts the capability-missing denial and the composed grant.
// CEP:WHAT: Pins the empty-set and wrong-class denials, the both-gates-pass grant, and the composite open gate's per-kind aggregation.
// CEP:WHY: A mode grant without the required capability class is still a denial (design.md 9.1), and one denied kind denies the whole open.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_capability_requirement_cannot_be_forged.
fn assert_capability_missing_denial_and_grant() {
    assert_eq!(
        check_access(
            ModeBits::from_raw(MODE_DIR_FULL),
            PrincipalClass::Other,
            AccessKind::Read,
            CapabilitySet::empty()
        )
        .unwrap_err(),
        VfsError::CapabilityMissing
    );
    assert_eq!(
        check_access(
            ModeBits::from_raw(MODE_DIR_FULL),
            PrincipalClass::Owner,
            AccessKind::Write,
            CapabilitySet::from_bits(CAP_FS_READ_BIT)
        )
        .unwrap_err(),
        VfsError::CapabilityMissing
    );
    assert!(check_access(
        ModeBits::from_raw(MODE_DIR_FULL),
        PrincipalClass::Other,
        AccessKind::Read,
        CapabilitySet::all()
    )
    .is_ok());
    assert_eq!(
        check_open(
            ModeBits::from_raw(MODE_DIR_FULL),
            PrincipalClass::Owner,
            OpenMode::from_bits(OPEN_READ_BIT | OPEN_WRITE_BIT),
            CapabilitySet::from_bits(CAP_FS_READ_BIT),
            MountFlags::empty()
        )
        .unwrap_err(),
        VfsError::CapabilityMissing
    );
}
