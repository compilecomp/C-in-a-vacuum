// CEP:FILE: source/kernel/civ-vfs/tests/vfs_tests.rs
// CEP:WHAT: Adversarial-dominant test matrix for the path grammar and the resolver: the grammar rejection arms with canonical forms and display strings, the mount-root barrier against dotdot chains and the lexical prefix bypass, forged child and parent indices with parent cycles and over-depth trails, and the composite parse-resolve-gate-descriptor lifecycle as the one middle scenario.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 6.2 and 6.4 make the fail-closed grammar, traversal prevention, and mount isolation the properties the syscall file layer must see pinned before it trusts the path surface, and the closed error taxonomy demands every walk-layer arm asserted at least once.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target with test-only std allocation for the node stores and parsed prefixes; the code under test allocates nothing and holds no hardware.
// CEP:COST: offline test execution; CC-class evidence generation, runtime cost irrelevant; the deep-chain scenario builds a CHAIN_NODES-sized store.
// CEP:EVIDENCE: cargo test -p civ-vfs output.
// CEP:SECURITY: Scenarios model the threat-model adversary TM-2: arbitrary paths and arbitrary node links (forged indices, cycles, missing parents, escape chains).
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-vfs ParsedPath, VfsNode, resolve, and the grammar and walk arms of VfsError
// CEP:TEST-QUOTA: 10 scenarios per change (four here, six in tests/vfs_table_tests.rs); Kani bounded proofs per proofs.rs (5 harnesses)
// CEP:TEST-DISTRIBUTION: 9 worst-case/adversarial (90%), 1 middle (10%) across the two files; happy paths embedded in the adversarial scenarios (canonical equality, barrier-respecting parent steps, the composite pipeline)
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-vfs output

//! Adversarial tests for the CIV virtual filesystem path grammar and
//! resolver. The mount table, descriptor table, and permission gate
//! matrices live in `tests/vfs_table_tests.rs`.

use civ_vfs::mount::{MountFlags, MountTable};
use civ_vfs::node::{MAX_CHILDREN, PARENT_NONE};
use civ_vfs::path::{ComponentKind, ParsedPath, MAX_PATH_BYTES, NAME_MAX, PATH_SEPARATOR};
use civ_vfs::perm::{check_open, CapabilitySet, ModeBits, PrincipalClass};
use civ_vfs::resolve::{resolve, ResolveTrail};
use civ_vfs::{FdTable, OpenMode, VfsError, VfsNode};

// Node index constants of the scenario stores.
const NODE_ROOT: u32 = 0;
const NODE_A: u32 = 1;
const NODE_B: u32 = 2;
const NODE_C: u32 = 3;
const NODE_TAIL: u32 = 4;
// An index beyond every scenario store, standing in for a forged link.
const FORGED_INDEX: u32 = 99;
// A mount root legal at insertion time against a deep store but out of the base store.
const NODE_BEYOND_BASE: u32 = 5;

// Scenario mode bits.
const MODE_DIR_FULL: u16 = 0o777;
const MODE_FILE_RW: u16 = 0o644;

// Resolver trail expectations.
const ONE_HOP: usize = 1;
const HAPPY_STEPS: usize = 3;
const HAPPY_HOPS: usize = 3;

// The root mount's identifier in the single-mount scenario table.
const MOUNT_ROOT_ID: u32 = 1;

// Grammar bounds crossed by exactly one.
const PATH_TOO_LONG_LEN: usize = MAX_PATH_BYTES + 1;
const NAME_OVER: usize = NAME_MAX + 1;
const CHILD_LIST_OVER: usize = MAX_CHILDREN + 1;

// Deep-chain store geometry: the trail budget is crossed before the chain ends.
const CHAIN_NODES: usize = 28;
const CHAIN_FIRST_PARENT: u32 = 2;
const CHAIN_BODY_FIRST: usize = 2;
const CHAIN_BODY_LAST: usize = 27;
const PARENT_STEP: u32 = 1;

// Scenario names and paths.
const ROOT_NAME: &[u8] = b"z";
const BRANCH_NAME: &[u8] = b"dir";
const PLAIN_NAME: &[u8] = b"file";
const LEAF_NAME: &[u8] = b"leaf";
const TAIL_NAME: &[u8] = b"tail";
const SPARE_NAME: &[u8] = b"spare";
const CHAIN_NAME: &[u8] = b"d";
const CHAIN_END_NAME: &[u8] = b"end";
const PATH_BRANCH: &[u8] = b"/dir";
const PATH_HAPPY_FILE: &[u8] = b"/dir/leaf/tail";
const PATH_DOTDOT_CHAIN: &[u8] = b"/dir/leaf/../../..";
const PATH_FILE_PARENT_STEP: &[u8] = b"/dir/leaf/tail/..";
const PATH_LEXICAL_BYPASS: &[u8] = b"/dir/../file";
const PATH_THROUGH_FILE: &[u8] = b"/file/leaf";
const PATH_UNKNOWN_ENTRY: &[u8] = b"/zz";
// Seventeen single-letter components, one past the component bound.
const PATH_COMPONENTS_OVER: &[u8] = b"/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a";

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

/// Parses an adversarial path and returns its typed rejection.
// CEP:WHAT: Wraps parse's rejection into the assertion-friendly error form.
// CEP:WHY: Grammar matrices assert exact arms; one helper keeps the unwrap_err discipline single-sited.
// CEP:STATUS: complete
// CEP:FAILURE: Aborts the cargo test run if an adversarial path unexpectedly parses.
// CEP:ASSUMES: The input is expected to fail the grammar.
// CEP:COST: O(path length) per call; test-side only.
// CEP:EVIDENCE: test_path_parse_rejects_adversarial_grammar.
fn parse_err(path: &[u8]) -> VfsError {
    ParsedPath::parse(path).unwrap_err()
}

/// Resolves a scenario path and returns its typed rejection.
// CEP:WHAT: Wraps resolve's rejection into the assertion-friendly error form.
// CEP:WHY: Resolver matrices assert exact arms; one helper keeps the parse-expect and unwrap_err discipline single-sited.
// CEP:STATUS: complete
// CEP:FAILURE: Aborts the cargo test run if a scenario path fails to parse or unexpectedly resolves.
// CEP:ASSUMES: The scenario store and table are built by the dedicated helpers.
// CEP:COST: O(components plus trail) per call; test-side only.
// CEP:EVIDENCE: test_resolver_rejects_forged_indices_and_cycles.
fn resolve_err(table: &MountTable, nodes: &[VfsNode], path: &[u8]) -> VfsError {
    let parsed = ParsedPath::parse(path).expect("scenario paths are grammar-legal");
    resolve(table, nodes, &parsed).unwrap_err()
}

/// Resolves a happy-path scenario path and returns its trail.
// CEP:WHAT: Wraps resolve's success into the assertion-friendly trail form.
// CEP:WHY: Embedded happy paths assert node, step, hop, and mount exactness; one helper keeps the expects single-sited.
// CEP:STATUS: complete
// CEP:FAILURE: Aborts the cargo test run if a happy-path scenario rejects.
// CEP:ASSUMES: The scenario store and table resolve the path by construction.
// CEP:COST: O(components plus trail) per call; test-side only.
// CEP:EVIDENCE: test_vfs_composite_open_read_close_succeeds.
fn resolve_ok(table: &MountTable, nodes: &[VfsNode], path: &[u8]) -> ResolveTrail {
    let parsed = ParsedPath::parse(path).expect("scenario paths are grammar-legal");
    resolve(table, nodes, &parsed).expect("happy-path scenarios must resolve")
}

/// Builds the base scenario store: a root directory, a branch directory with a leaf directory and a tail file, and a plain file.
// CEP:WHAT: Builds the base five-node store as a test-side Vec.
// CEP:WHY: Resolver and composite scenarios need one well-formed tree; the deliberate Vec stands in for kernel-owned node memory while the code under test stays allocation-free.
// CEP:STATUS: complete
// CEP:FAILURE: Aborts the cargo test run if a static name fails the grammar.
// CEP:ASSUMES: Test-side allocation only; the node links are internally consistent by construction.
// CEP:COST: O(name copies) per call; test-side only.
// CEP:EVIDENCE: test_resolver_traversal_attack_dotdot_chain_blocked.
fn store() -> Vec<VfsNode> {
    let root = VfsNode::directory(ROOT_NAME, ModeBits::from_raw(MODE_DIR_FULL))
        .expect("static names are grammar-legal")
        .with_children(&[NODE_A, NODE_B])
        .expect("two children fit the list bound");
    let branch = VfsNode::directory(BRANCH_NAME, ModeBits::from_raw(MODE_DIR_FULL))
        .expect("static names are grammar-legal")
        .with_parent(NODE_ROOT)
        .with_children(&[NODE_C])
        .expect("one child fits the list bound");
    let plain = VfsNode::file(PLAIN_NAME, ModeBits::from_raw(MODE_FILE_RW))
        .expect("static names are grammar-legal")
        .with_parent(NODE_ROOT);
    let leaf = VfsNode::directory(LEAF_NAME, ModeBits::from_raw(MODE_DIR_FULL))
        .expect("static names are grammar-legal")
        .with_parent(NODE_A)
        .with_children(&[NODE_TAIL])
        .expect("one child fits the list bound");
    let tail = VfsNode::file(TAIL_NAME, ModeBits::from_raw(MODE_FILE_RW))
        .expect("static names are grammar-legal")
        .with_parent(NODE_C);
    vec![root, branch, plain, leaf, tail]
}

/// Builds a two-node store whose branch carries a caller-chosen parent link.
// CEP:WHAT: Builds the linked adversarial store with one forged, cyclic, or missing parent link.
// CEP:WHY: The trail-validation arms (NodeIndexInvalid, CycleDetected, MountEscape) each need the same shape with one hostile parent value; one builder keeps the mutation single-field.
// CEP:STATUS: complete
// CEP:FAILURE: Aborts the cargo test run if a static name fails the grammar.
// CEP:ASSUMES: The parent value is intentionally unvalidated caller data (TM-2).
// CEP:COST: O(name copies) per call; test-side only.
// CEP:EVIDENCE: test_resolver_rejects_forged_indices_and_cycles.
fn linked_store(child_parent: u32) -> Vec<VfsNode> {
    let root = VfsNode::directory(ROOT_NAME, ModeBits::from_raw(MODE_DIR_FULL))
        .expect("static names are grammar-legal")
        .with_children(&[NODE_A])
        .expect("one child fits the list bound");
    let branch = VfsNode::directory(BRANCH_NAME, ModeBits::from_raw(MODE_DIR_FULL))
        .expect("static names are grammar-legal")
        .with_parent(child_parent);
    vec![root, branch]
}

/// Builds the two-node store whose root carries one forged child link.
// CEP:WHAT: Builds the forged-child store with an out-of-store child index.
// CEP:WHY: The walk validates every child link before dereference (TM-2); the store is the minimal input that exercises the forged-child arm.
// CEP:STATUS: complete
// CEP:FAILURE: Aborts the cargo test run if a static name fails the grammar.
// CEP:ASSUMES: The child link is intentionally out of bounds.
// CEP:COST: O(name copies) per call; test-side only.
// CEP:EVIDENCE: test_resolver_rejects_forged_indices_and_cycles.
fn forged_child_store() -> Vec<VfsNode> {
    let root = VfsNode::directory(ROOT_NAME, ModeBits::from_raw(MODE_DIR_FULL))
        .expect("static names are grammar-legal")
        .with_children(&[FORGED_INDEX])
        .expect("one child fits the list bound");
    let spare = VfsNode::file(SPARE_NAME, ModeBits::from_raw(MODE_FILE_RW))
        .expect("static names are grammar-legal");
    vec![root, spare]
}

/// Builds the deep acyclic chain whose trail crosses the hop budget.
// CEP:WHAT: Builds the CHAIN_NODES-sized store with a parent chain that outruns the trail budget.
// CEP:WHY: The DepthExceeded arm needs a parent chain longer than the hop bound that never reaches the mount root; the chain is acyclic so only the depth arm fires.
// CEP:STATUS: complete
// CEP:FAILURE: Aborts the cargo test run if a static name fails the grammar.
// CEP:ASSUMES: The chain from the branch never reaches the root and ends at the no-parent sentinel.
// CEP:COST: O(CHAIN_NODES) per call; test-side only.
// CEP:EVIDENCE: test_resolver_rejects_forged_indices_and_cycles.
fn deep_chain_store() -> Vec<VfsNode> {
    let mut nodes = Vec::with_capacity(CHAIN_NODES);
    nodes.push(
        VfsNode::directory(ROOT_NAME, ModeBits::from_raw(MODE_DIR_FULL))
            .expect("static names are grammar-legal")
            .with_children(&[NODE_A])
            .expect("one child fits the list bound"),
    );
    nodes.push(
        VfsNode::directory(BRANCH_NAME, ModeBits::from_raw(MODE_DIR_FULL))
            .expect("static names are grammar-legal")
            .with_parent(CHAIN_FIRST_PARENT),
    );
    for index in CHAIN_BODY_FIRST..CHAIN_BODY_LAST {
        nodes.push(
            VfsNode::directory(CHAIN_NAME, ModeBits::from_raw(MODE_DIR_FULL))
                .expect("static names are grammar-legal")
                .with_parent(index as u32 + PARENT_STEP),
        );
    }
    nodes.push(
        VfsNode::directory(CHAIN_END_NAME, ModeBits::from_raw(MODE_DIR_FULL))
            .expect("static names are grammar-legal"),
    );
    nodes
}

/// Builds the scenario mount table with only the root mount.
// CEP:WHAT: Builds the root-mount table over the caller's store size.
// CEP:WHY: Resolver scenarios walk under the namespace cover; one constructor keeps the insert-expect discipline single-sited.
// CEP:STATUS: complete
// CEP:FAILURE: Aborts the cargo test run if the root mount fails to insert.
// CEP:ASSUMES: The root node index is inside the store the caller passes at resolve time.
// CEP:COST: O(table size) per call; test-side only.
// CEP:EVIDENCE: test_resolver_traversal_attack_dotdot_chain_blocked.
fn root_table(node_count: usize) -> MountTable {
    let mut table = MountTable::new();
    table
        .insert(&prefix(b"/"), NODE_ROOT, node_count, MountFlags::empty())
        .expect("the root mount is insertable");
    table
}

/// Builds the over-length path of the grammar scenario.
// CEP:WHAT: Builds the PATH_TOO_LONG_LEN-byte filler path.
// CEP:WHY: The PathTooLong arm needs a slice past the length bound; the filler bytes are grammar-legal so only the length arm fires.
// CEP:STATUS: complete
// CEP:FAILURE: none; total builder.
// CEP:ASSUMES: Test-side allocation only.
// CEP:COST: O(path length) per call; test-side only.
// CEP:EVIDENCE: test_path_parse_rejects_adversarial_grammar.
fn oversize_path() -> Vec<u8> {
    vec![b'x'; PATH_TOO_LONG_LEN]
}

/// Builds the over-length component path of the grammar scenario.
// CEP:WHAT: Builds the one-component path whose name exceeds the name bound.
// CEP:WHY: The ComponentTooLong arm needs a single component past NAME_MAX with the total length inside the path bound.
// CEP:STATUS: complete
// CEP:FAILURE: none; total builder.
// CEP:ASSUMES: Test-side allocation only.
// CEP:COST: O(name length) per call; test-side only.
// CEP:EVIDENCE: test_path_parse_rejects_adversarial_grammar.
fn oversize_name_path() -> Vec<u8> {
    let mut path = vec![PATH_SEPARATOR];
    path.extend_from_slice(&[b'x'; NAME_OVER]);
    path
}

#[test]
// CEP:WHAT: Rejects every adversarial grammar class with its exact arm (empty, over-length, NUL, control, backslash, delete, double and trailing separators, over-length component, over-count components), pins the display strings of the path layer, and embeds the canonical-equality happy path.
// CEP:WHY: The parser is the untrusted-input boundary every later layer trusts (design.md 6.4; TM-2); the exact-arm matrix and the fixed display strings keep the boundary classification deterministic.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the scenario.
// CEP:ASSUMES: Host test target; grammar bounds are the crate constants.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-vfs test_path_parse_rejects_adversarial_grammar.
fn test_path_parse_rejects_adversarial_grammar() {
    assert_path_length_and_alphabet_rejections();
    assert_path_component_rejections();
    assert_path_display_strings();
    assert_grammar_canonical_forms();
}

#[test]
// CEP:WHAT: Blocks the traversal attacks at the mount-root barrier: a parent chain from the root, a long dotdot chain through the tree, a parent step out of a file, and the lexical mount-prefix bypass; embeds the barrier-respecting happy parent walk.
// CEP:WHY: design.md 6.4 path traversal prevention and mount isolation: '..' must not escape the serving mount, and the barrier must fail closed rather than clamp (the documented design choice).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the scenario.
// CEP:ASSUMES: Host test target; the base store and root mount come from the scenario helpers.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-vfs test_resolver_traversal_attack_dotdot_chain_blocked.
fn test_resolver_traversal_attack_dotdot_chain_blocked() {
    let nodes = store();
    let table = root_table(nodes.len());
    assert_eq!(resolve_err(&table, &nodes, b"/.."), VfsError::MountEscape);
    assert_eq!(
        resolve_err(&table, &nodes, PATH_DOTDOT_CHAIN),
        VfsError::MountEscape
    );
    assert_eq!(
        resolve_err(&table, &nodes, PATH_FILE_PARENT_STEP),
        VfsError::NotADirectory
    );
    assert_lexical_prefix_bypass_blocked();
    let trail = resolve_ok(&table, &nodes, b"/dir/leaf/..");
    assert_eq!(trail.node(), NODE_A);
    assert_eq!(trail.hops(), ONE_HOP);
    assert_eq!(trail.mount().as_u32(), MOUNT_ROOT_ID);
}

#[test]
// CEP:WHAT: Rejects forged child and parent indices, mount roots left outside a shrunk store, missing entries, file intermediates, illegal node names, over-long child lists, parent cycles, over-depth chains, and missing parent trails, each with its exact arm; pins the resolver layer's display strings.
// CEP:WHY: Node links are untrusted caller data (TM-2, design.md 6.4): every index is validated before dereference and every trail failure classifies with a typed arm; the matrix pins the whole walk/trail taxonomy.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the scenario.
// CEP:ASSUMES: Host test target; adversarial stores come from the dedicated builders.
// CEP:COST: offline test execution; the deep-chain scenario builds a CHAIN_NODES-sized store.
// CEP:EVIDENCE: cargo test -p civ-vfs test_resolver_rejects_forged_indices_and_cycles.
fn test_resolver_rejects_forged_indices_and_cycles() {
    assert_forged_child_link_rejected();
    assert_forged_parent_link_rejected();
    assert_shrunk_store_root_rejected();
    assert_walk_miss_and_file_intermediate_rejected();
    assert_node_name_grammar_rejected();
    assert_child_list_bound_enforced();
    assert_parent_cycle_detected();
    assert_deep_chain_reports_depth();
    assert_missing_parent_trail_escalates();
    assert_resolver_display_strings();
}

#[test]
// CEP:WHAT: The one middle scenario: parses, mounts, resolves the deep happy path to the exact node, step, and hop counts, passes the composite open gate for the file's mode, and runs the descriptor lifecycle (open, resolve, close, stale-after-close) end to end.
// CEP:WHY: The syscall file layer consumes the VFS surface as one pipeline (design.md 6.2); one known-good composite pins the integration shape the adversarial scenarios mutate.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the scenario.
// CEP:ASSUMES: Host test target; every stage uses the public API surface only.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-vfs test_vfs_composite_open_read_close_succeeds.
fn test_vfs_composite_open_read_close_succeeds() {
    let nodes = store();
    let table = root_table(nodes.len());
    let trail = resolve_ok(&table, &nodes, PATH_HAPPY_FILE);
    assert_eq!(trail.node(), NODE_TAIL);
    assert_eq!(trail.steps(), HAPPY_STEPS);
    assert_eq!(trail.hops(), HAPPY_HOPS);
    assert!(check_open(
        ModeBits::from_raw(MODE_FILE_RW),
        PrincipalClass::Owner,
        OpenMode::read(),
        CapabilitySet::all(),
        MountFlags::empty()
    )
    .is_ok());
    assert_descriptor_lifecycle_closes_cleanly(trail.node());
}

/// Asserts the length and byte-alphabet grammar rejections.
// CEP:WHAT: Pins the empty, over-length, NUL, control, backslash, and delete arms.
// CEP:WHY: The byte scan is the grammar's first classification stage; each byte class must reject with its own arm in the documented order.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_path_parse_rejects_adversarial_grammar.
fn assert_path_length_and_alphabet_rejections() {
    assert_eq!(parse_err(b""), VfsError::PathEmpty);
    assert_eq!(parse_err(&oversize_path()), VfsError::PathTooLong);
    assert_eq!(parse_err(b"/a\0b"), VfsError::NullByte);
    assert_eq!(parse_err(b"/a\\b"), VfsError::InvalidEscape);
    assert_eq!(parse_err(b"/a\x01b"), VfsError::InvalidEscape);
    assert_eq!(parse_err(b"/a\x7fb"), VfsError::InvalidEscape);
}

/// Asserts the component-level grammar rejections.
// CEP:WHAT: Pins the double-separator, trailing-separator, over-length name, and over-count component arms.
// CEP:WHY: The component split is the grammar's final stage; the separator must not smuggle structure and the bounds must reject on the far side.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_path_parse_rejects_adversarial_grammar.
fn assert_path_component_rejections() {
    assert_eq!(parse_err(b"/a//b"), VfsError::EmptyComponent);
    assert_eq!(parse_err(b"/a/"), VfsError::EmptyComponent);
    assert_eq!(parse_err(&oversize_name_path()), VfsError::ComponentTooLong);
    assert_eq!(parse_err(PATH_COMPONENTS_OVER), VfsError::TooManyComponents);
}

/// Asserts the display strings of the path grammar layer.
// CEP:WHAT: Pins the fixed diagnostics of the grammar arms and the node-name arm.
// CEP:WHY: Kernel diagnostics are fixed strings by contract (design.md CIV-REQ-009); the strings must not drift with refactors.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_path_parse_rejects_adversarial_grammar.
fn assert_path_display_strings() {
    assert_eq!(VfsError::PathEmpty.to_string(), "path is empty");
    assert_eq!(
        VfsError::PathTooLong.to_string(),
        "path exceeds the length bound"
    );
    assert_eq!(
        VfsError::TooManyComponents.to_string(),
        "path has too many components"
    );
    assert_eq!(
        VfsError::ComponentTooLong.to_string(),
        "component exceeds the name length bound"
    );
    assert_eq!(VfsError::NullByte.to_string(), "path contains the NUL byte");
    assert_eq!(
        VfsError::InvalidEscape.to_string(),
        "path byte outside the component alphabet"
    );
    assert_eq!(
        VfsError::EmptyComponent.to_string(),
        "separator bounds an empty component"
    );
    assert_eq!(
        VfsError::InvalidName.to_string(),
        "node name is not a legal name component"
    );
}

/// Asserts the canonical happy-path forms of the grammar.
// CEP:WHAT: Pins dropped-marker equality, the root form, the relative flag, and the parent component shape.
// CEP:WHY: Normalization semantics (current-directory markers dropped, parent markers kept) are the grammar's accepted-input contract the resolver builds on.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_path_parse_rejects_adversarial_grammar.
fn assert_grammar_canonical_forms() {
    assert_eq!(prefix(b"/a/./b"), prefix(b"/a/b"));
    assert_eq!(prefix(b"/"), ParsedPath::root());
    assert!(!prefix(b"a/b").is_absolute());
    assert_eq!(
        prefix(b"/a/..")
            .component(1)
            .expect("the parent component exists")
            .kind,
        ComponentKind::Parent
    );
}

/// Asserts the lexical mount-prefix bypass hits the barrier.
// CEP:WHAT: Resolves the bypass path under a mount whose prefix the attacker climbs out of.
// CEP:WHY: The bypass selects the deeper mount by its prefix and then applies '..' at the mount root; the barrier must fire exactly as it does for direct chains (design.md 6.4).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; the split table mounts only the branch prefix.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_resolver_traversal_attack_dotdot_chain_blocked.
fn assert_lexical_prefix_bypass_blocked() {
    let nodes = store();
    let mut table = MountTable::new();
    assert!(table
        .insert(&prefix(b"/dir"), NODE_A, nodes.len(), MountFlags::empty())
        .is_ok());
    assert_eq!(
        resolve_err(&table, &nodes, PATH_LEXICAL_BYPASS),
        VfsError::MountEscape
    );
}

/// Asserts a forged child link rejects the resolve.
// CEP:WHAT: Resolves under a root whose child link is out of store.
// CEP:WHY: Every child link is validated before dereference (TM-2); the forged link must fail the walk before any array read.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_resolver_rejects_forged_indices_and_cycles.
fn assert_forged_child_link_rejected() {
    let nodes = forged_child_store();
    let table = root_table(nodes.len());
    assert_eq!(
        resolve_err(&table, &nodes, b"/x"),
        VfsError::NodeIndexInvalid
    );
}

/// Asserts a forged parent link rejects the trail validation.
// CEP:WHAT: Resolves under a branch whose parent link is out of store.
// CEP:WHY: The trail validation re-checks every parent link against the live array (TM-2); a forged link must fail closed after the walk.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_resolver_rejects_forged_indices_and_cycles.
fn assert_forged_parent_link_rejected() {
    let nodes = linked_store(FORGED_INDEX);
    let table = root_table(nodes.len());
    assert_eq!(
        resolve_err(&table, &nodes, PATH_BRANCH),
        VfsError::NodeIndexInvalid
    );
}

/// Asserts a mount root left outside a shrunk store rejects the resolve.
// CEP:WHAT: Resolves over a store smaller than the one the mount was validated against.
// CEP:WHY: The resolver re-validates the mount root against the live array (TM-2): the caller's store may shrink between insertion and resolution.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; the insert-time store is the deep-chain size.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_resolver_rejects_forged_indices_and_cycles.
fn assert_shrunk_store_root_rejected() {
    let nodes = store();
    let mut table = MountTable::new();
    assert!(table
        .insert(
            &prefix(b"/"),
            NODE_BEYOND_BASE,
            CHAIN_NODES,
            MountFlags::empty()
        )
        .is_ok());
    assert_eq!(
        resolve_err(&table, &nodes, b"/"),
        VfsError::NodeIndexInvalid
    );
}

/// Asserts the walk's miss and file-intermediate rejections.
// CEP:WHAT: Resolves an unknown entry name and two file-intermediate shapes.
// CEP:WHY: The walk must classify a missing child and a non-directory intermediate exactly (design.md 6.2), including the file-followed-by-parent shape.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_resolver_rejects_forged_indices_and_cycles.
fn assert_walk_miss_and_file_intermediate_rejected() {
    let nodes = store();
    let table = root_table(nodes.len());
    assert_eq!(
        resolve_err(&table, &nodes, PATH_UNKNOWN_ENTRY),
        VfsError::NoSuchEntry
    );
    assert_eq!(
        resolve_err(&table, &nodes, PATH_THROUGH_FILE),
        VfsError::NotADirectory
    );
    assert_eq!(
        resolve_err(&table, &nodes, PATH_FILE_PARENT_STEP),
        VfsError::NotADirectory
    );
}

/// Asserts the node-name grammar rejections at the store boundary.
// CEP:WHAT: Pins the empty, marker, over-length, NUL, and escape name arms of the node constructors.
// CEP:WHY: Node names are untrusted caller data sharing the path grammar (TM-2); a name must not smuggle markers or rejected bytes into the store.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_resolver_rejects_forged_indices_and_cycles.
fn assert_node_name_grammar_rejected() {
    assert_eq!(
        VfsNode::directory(b"", ModeBits::from_raw(MODE_DIR_FULL)).unwrap_err(),
        VfsError::InvalidName
    );
    assert_eq!(
        VfsNode::directory(b".", ModeBits::from_raw(MODE_DIR_FULL)).unwrap_err(),
        VfsError::InvalidName
    );
    assert_eq!(
        VfsNode::directory(b"..", ModeBits::from_raw(MODE_DIR_FULL)).unwrap_err(),
        VfsError::InvalidName
    );
    assert_eq!(
        VfsNode::file(&[b'x'; NAME_OVER], ModeBits::from_raw(MODE_FILE_RW)).unwrap_err(),
        VfsError::ComponentTooLong
    );
    assert_eq!(
        VfsNode::file(b"a\0", ModeBits::from_raw(MODE_FILE_RW)).unwrap_err(),
        VfsError::NullByte
    );
    assert_eq!(
        VfsNode::file(b"a\\", ModeBits::from_raw(MODE_FILE_RW)).unwrap_err(),
        VfsError::InvalidEscape
    );
}

/// Asserts the child-list bound of the link builder.
// CEP:WHAT: Pins the TooManyChildren arm of with_children.
// CEP:WHY: The fixed child list is the store's allocation-free bound; the builder must reject an over-long slice before copying.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_resolver_rejects_forged_indices_and_cycles.
fn assert_child_list_bound_enforced() {
    let wide: [u32; CHILD_LIST_OVER] = [NODE_A; CHILD_LIST_OVER];
    let built = VfsNode::directory(ROOT_NAME, ModeBits::from_raw(MODE_DIR_FULL))
        .expect("static names are grammar-legal");
    assert_eq!(
        built.with_children(&wide).unwrap_err(),
        VfsError::TooManyChildren
    );
}

/// Asserts a cyclic parent chain rejects the trail validation.
// CEP:WHAT: Resolves under a branch whose parent link points at itself.
// CEP:WHY: Caller data may cycle (TM-2); the tortoise-hare walk must detect the cycle and fail closed with the cycle arm.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_resolver_rejects_forged_indices_and_cycles.
fn assert_parent_cycle_detected() {
    let nodes = linked_store(NODE_A);
    let table = root_table(nodes.len());
    assert_eq!(
        resolve_err(&table, &nodes, PATH_BRANCH),
        VfsError::CycleDetected
    );
}

/// Asserts an over-depth parent chain reports the depth arm.
// CEP:WHAT: Resolves the branch of the deep acyclic chain.
// CEP:WHY: The trail budget bounds the validation work; a chain that outruns it must fail closed with the depth arm, not loop forever.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; the chain is acyclic so only the depth arm can fire.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_resolver_rejects_forged_indices_and_cycles.
fn assert_deep_chain_reports_depth() {
    let nodes = deep_chain_store();
    let table = root_table(nodes.len());
    assert_eq!(
        resolve_err(&table, &nodes, PATH_BRANCH),
        VfsError::DepthExceeded
    );
}

/// Asserts a missing parent link escalates to the escape arm.
// CEP:WHAT: Resolves under a branch whose parent link is the no-parent sentinel.
// CEP:WHY: A resolved node whose trail never reaches the mount root is outside the mount's subtree; the trail must reject it as an escape (design.md 6.4).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_resolver_rejects_forged_indices_and_cycles.
fn assert_missing_parent_trail_escalates() {
    let nodes = linked_store(PARENT_NONE);
    let table = root_table(nodes.len());
    assert_eq!(
        resolve_err(&table, &nodes, PATH_BRANCH),
        VfsError::MountEscape
    );
}

/// Asserts the display strings of the resolver layer.
// CEP:WHAT: Pins the fixed diagnostics of the walk and trail arms.
// CEP:WHY: Kernel diagnostics are fixed strings by contract (design.md CIV-REQ-009); the strings must not drift with refactors.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_resolver_rejects_forged_indices_and_cycles.
fn assert_resolver_display_strings() {
    assert_eq!(
        VfsError::NodeIndexInvalid.to_string(),
        "node index outside the node array"
    );
    assert_eq!(
        VfsError::NoSuchEntry.to_string(),
        "no entry matches the path component"
    );
    assert_eq!(
        VfsError::NotADirectory.to_string(),
        "intermediate component is not a directory"
    );
    assert_eq!(
        VfsError::TooManyChildren.to_string(),
        "node child list exceeds the bound"
    );
    assert_eq!(
        VfsError::CycleDetected.to_string(),
        "parent chain revisits a node"
    );
    assert_eq!(
        VfsError::DepthExceeded.to_string(),
        "parent chain exceeds the hop bound"
    );
}

/// Asserts the descriptor lifecycle of the composite scenario.
// CEP:WHAT: Pins the open, live lookup, close, and stale-after-close sequence for the resolved node.
// CEP:WHY: The syscall file layer consumes the descriptor surface as one lifecycle; the closed handle must be stale immediately.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: test_vfs_composite_open_read_close_succeeds.
fn assert_descriptor_lifecycle_closes_cleanly(node: u32) {
    let mut table = FdTable::new();
    let handle = table
        .open(node, OpenMode::read())
        .expect("a fresh table has a free slot");
    assert_eq!(
        table.lookup(handle).expect("the live handle resolves").node,
        node
    );
    assert!(table.close(handle).is_ok());
    assert_eq!(table.lookup(handle).unwrap_err(), VfsError::FdStale);
}
