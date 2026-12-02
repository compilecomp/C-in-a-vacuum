// CEP:FILE: source/kernel/civ-vfs/src/node.rs
// CEP:WHAT: The caller-provided node store model: one VfsNode with a grammar-validated name, a parent link, a bounded child index list, a kind, and mode bits, plus the total constructors and link builders the resolver walks.
// CEP:WHY: design.md 6.2 requires an inode/object model behind the VFS while this crate stays a host-testable model that never allocates; a flat node array with parent/child links is the store the resolver validates every index against (threat model TM-2: the links are untrusted caller data), and the real inode store is the declared CEP-135 integration.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Constructors return typed errors from the shared component grammar (InvalidName, ComponentTooLong, NullByte, InvalidEscape) and TooManyChildren from the link builder; no constructor path can forge child_count above MAX_CHILDREN because the fields are private.
// CEP:ASSUMES: The node array is caller-owned and mutable outside this crate's control between calls; every index the resolver reads is re-validated against the array length at use time; parent links use the PARENT_NONE sentinel for roots.
// CEP:COST: O(name length) construction, O(children) link building, O(1) accessors; the node is roughly 80 bytes.
// CEP:EVIDENCE: the resolver matrix in tests/vfs_tests.rs; Kani harness proof_resolver_cycle_terminates (symbolic parent and child links over the node array).
// CEP:SECURITY: Child and parent indices are arbitrary caller data (TM-2): the constructor bounds only the count and name; index validity is enforced by the resolver at every dereference, never assumed here.

//! The node store model behind the resolver.

use crate::error::VfsError;
use crate::path::{self, ParsedPath};
use crate::perm::ModeBits;

/// The maximum child links one node carries.
// CEP:WHAT: The child-count bound constant.
// CEP:WHY: Fixed arrays replace allocation; the bound is the rejection ceiling for the link builder (TooManyChildren).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: A model bound, not a tunable.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: the TooManyChildren arm in test_resolver_rejects_forged_indices_and_cycles.
pub const MAX_CHILDREN: usize = 8;

/// The parent-link sentinel meaning "no parent".
// CEP:WHAT: The no-parent sentinel constant.
// CEP:WHY: Mount roots and disconnected nodes need an explicit out-of-index marker the resolver turns into the typed MountEscape arm at the root barrier.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The sentinel is u32::MAX, far above any real array length in the model.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: the MountEscape arms across the resolver tests.
pub const PARENT_NONE: u32 = u32::MAX;

/// The node kind: directories can be walked through, files cannot.
// CEP:WHAT: The node kind enum.
// CEP:WHY: The resolver's intermediate-component directory check (NotADirectory) needs the distinction; design.md 6.2 separates directory and file objects.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type.
// CEP:ASSUMES: none.
// CEP:COST: O(1); fieldless enum.
// CEP:EVIDENCE: the NotADirectory arm in test_resolver_rejects_forged_indices_and_cycles.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum NodeKind {
    /// A directory: may carry children and may be walked through.
    Directory,
    /// A file: may be resolved as a final component only.
    File,
}

/// One node of the caller-provided store.
///
/// Fields are private: the only construction paths are the constructors
/// and link builders, so the name is grammar-validated, the name length
/// fits `NAME_MAX`, and the child count fits `MAX_CHILDREN`. The link
/// *values* (parent index, child indices) are caller data and are
/// validated by the resolver against the array bounds at every use
/// (threat model TM-2).
// CEP:WHAT: The node store entry: validated name, parent link, bounded child links, kind, and mode bits.
// CEP:WHY: design.md 6.2 requires the inode/object model surface behind the VFS; one plain-data node with private fields keeps every invariant (name grammar, length bounds) constructor-enforced while link values stay honestly untrusted for the resolver.
// CEP:STATUS: complete
// CEP:FAILURE: Construction fails closed through the shared grammar; there is no mutation path that can violate the stored invariants.
// CEP:ASSUMES: Mode bits arrive as raw u16 and are masked by ModeBits::from_raw; the real inode store wiring is ticket CEP-135.
// CEP:COST: O(name length) to build; O(1) accessors; roughly 80 bytes per node.
// CEP:EVIDENCE: node-name and child-count arms in the resolver tests; the resolver proof over symbolic links.
// CEP:SECURITY: Private fields prevent forging child_count or name_len outside the constructors; link values are untrusted by design and validated downstream (TM-2).
#[derive(Clone, Debug)]
pub struct VfsNode {
    name: [u8; path::NAME_MAX],
    name_len: u8,
    parent: u32,
    children: [u32; MAX_CHILDREN],
    child_count: u8,
    kind: NodeKind,
    mode: ModeBits,
}

impl VfsNode {
    /// Builds a directory node with a grammar-validated name.
    // CEP:WHAT: Constructs a directory node from a candidate name.
    // CEP:WHY: Directory entries are the walk structure of the store (design.md 6.2); the constructor routes the name through the shared grammar so node names and path components are one alphabet.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns the validate_component grammar errors; never panics.
    // CEP:ASSUMES: Parent defaults to PARENT_NONE and children default to empty.
    // CEP:COST: O(name length).
    // CEP:EVIDENCE: resolver scenarios across tests/vfs_tests.rs.
    // CEP:SECURITY: The name is untrusted caller data validated at construction (TM-2).
    pub fn directory(name: &[u8], mode: ModeBits) -> Result<Self, VfsError> {
        Self::new(NodeKind::Directory, name, mode)
    }

    /// Builds a file node with a grammar-validated name.
    // CEP:WHAT: Constructs a file node from a candidate name.
    // CEP:WHY: Files are terminal resolution targets (design.md 6.2); the constructor is the same grammar gate as directories with the kind fixed.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns the validate_component grammar errors; never panics.
    // CEP:ASSUMES: Parent defaults to PARENT_NONE and children default to empty (files carry no children).
    // CEP:COST: O(name length).
    // CEP:EVIDENCE: the NotADirectory arm in test_resolver_rejects_forged_indices_and_cycles.
    // CEP:SECURITY: The name is untrusted caller data validated at construction (TM-2).
    pub fn file(name: &[u8], mode: ModeBits) -> Result<Self, VfsError> {
        Self::new(NodeKind::File, name, mode)
    }

    /// The node's name bytes as stored.
    // CEP:WHAT: Borrows the node's name bytes.
    // CEP:WHY: The resolver matches path components against names; the accessor keeps the fixed array private.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The slice length is the constructor-validated name length.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: resolver name matching across the tests and the proof.
    #[inline]
    pub fn name(&self) -> &[u8] {
        &self.name[..self.name_len as usize]
    }

    /// The parent link as stored (PARENT_NONE when the node claims no parent).
    // CEP:WHAT: Returns the stored parent link.
    // CEP:WHY: Parent traversal and trail validation read the link; the value is caller data validated by the resolver at use.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The value is untrusted (may be out of bounds); validity is a resolver decision.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: the resolver proof over symbolic parents.
    #[inline]
    pub const fn parent(&self) -> u32 {
        self.parent
    }

    /// The child link at `slot`, or None when the slot is outside the stored list.
    // CEP:WHAT: Returns the stored child link at one slot as an Option.
    // CEP:WHY: The resolver scans child links by index and every public accessor must be total (no panic on any caller input); the Option marks the out-of-list arm explicitly instead of an indexing panic.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; returns None for slots at or above MAX_CHILDREN; total over every slot value.
    // CEP:ASSUMES: The value is untrusted (may be out of the node array's bounds).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: the resolver proof over symbolic children.
    #[inline]
    pub fn child(&self, slot: usize) -> Option<u32> {
        self.children.get(slot).copied()
    }

    /// The number of child links carried.
    // CEP:WHAT: Returns the stored child count.
    // CEP:WHY: The resolver bounds its scan; the constructor guarantees the count fits MAX_CHILDREN.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Constructor-enforced bound.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: the TooManyChildren arm in the resolver tests.
    #[inline]
    pub const fn child_count(&self) -> usize {
        self.child_count as usize
    }

    /// The node kind.
    // CEP:WHAT: Returns the node kind.
    // CEP:WHY: The intermediate-component directory check reads the kind.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: the NotADirectory arm in the resolver tests.
    #[inline]
    pub const fn kind(&self) -> NodeKind {
        self.kind
    }

    /// The node's mode bits.
    // CEP:WHAT: Returns the node's mode bits.
    // CEP:WHY: The permission gate consumes per-node mode bits (design.md 6.4 file permissions).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Bits above the permission mask were dropped at ModeBits construction.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: the permission matrix in tests/vfs_table_tests.rs.
    #[inline]
    pub const fn mode(&self) -> ModeBits {
        self.mode
    }

    /// Sets the parent link (builder).
    // CEP:WHAT: Sets the parent link on a consumed node.
    // CEP:WHY: Store assembly is caller-driven; a total builder keeps link forging explicit and unvalidated by design (the resolver validates).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function (the link value is intentionally unvalidated).
    // CEP:ASSUMES: The caller owns link validity; PARENT_NONE marks roots.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: store assembly across the tests and the proof.
    #[inline]
    pub fn with_parent(mut self, parent: u32) -> Self {
        self.parent = parent;
        self
    }

    /// Copies the child links from a slice (builder).
    // CEP:WHAT: Sets the child link list from a caller slice.
    // CEP:WHY: Store assembly needs the bounded copy; the length check is the TooManyChildren arm and the link values stay unvalidated caller data.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns TooManyChildren when the slice exceeds MAX_CHILDREN; the node is unchanged on rejection (the copy happens after the bound check).
    // CEP:ASSUMES: The caller owns link validity.
    // CEP:COST: O(children).
    // CEP:EVIDENCE: the TooManyChildren arm in test_resolver_rejects_forged_indices_and_cycles.
    // CEP:SECURITY: Only the count is checked here; index validity is the resolver's per-dereference check (TM-2).
    pub fn with_children(mut self, children: &[u32]) -> Result<Self, VfsError> {
        if children.len() > MAX_CHILDREN {
            return Err(VfsError::TooManyChildren);
        }
        self.children[..children.len()].copy_from_slice(children);
        self.child_count = children.len() as u8;
        Ok(self)
    }

    /// Builds the zeroed node of a kind before the name copy.
    // CEP:WHAT: Constructs the internal zeroed form with a grammar-validated name.
    // CEP:WHY: One private core constructor keeps the shared validation single-gated for the directory and file wrappers.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns the validate_component grammar errors; never panics.
    // CEP:ASSUMES: Zeroed links mean PARENT_NONE and no children.
    // CEP:COST: O(name length).
    // CEP:EVIDENCE: the grammar arms asserted through the public wrappers.
    fn new(kind: NodeKind, name: &[u8], mode: ModeBits) -> Result<Self, VfsError> {
        ParsedPath::validate_component(name)?;
        let mut node = Self::zeroed(kind, mode);
        node.name[..name.len()].copy_from_slice(name);
        node.name_len = name.len() as u8;
        Ok(node)
    }

    /// The zeroed internal form used by the core constructor.
    // CEP:WHAT: Constructs the zeroed node of a kind.
    // CEP:WHY: One canonical zero state keeps the fixed arrays deterministic.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: compile-time fold.
    // CEP:EVIDENCE: constructor usage across the crate.
    const fn zeroed(kind: NodeKind, mode: ModeBits) -> Self {
        Self {
            name: [0; path::NAME_MAX],
            name_len: 0,
            parent: PARENT_NONE,
            children: [0; MAX_CHILDREN],
            child_count: 0,
            kind,
            mode,
        }
    }
}
