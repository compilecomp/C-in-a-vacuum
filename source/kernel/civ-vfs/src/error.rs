// CEP:FILE: source/kernel/civ-vfs/src/error.rs
// CEP:WHAT: The closed error taxonomy of the VFS model covering every failure mode of its public API: the path grammar arms, the mount table arms, the resolver arms over untrusted node links, the file-descriptor table arms, and the permission gate arms.
// CEP:WHY: Standards Law 6 requires explicit, bounded failure behavior; design.md 6.2 names the filesystem error manager as a framework component, and one total error enum makes every parse, insert, lookup, resolve, open, close, and gate decision nameable at call sites and in proofs instead of a panic or a silent fallthrough.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The type itself represents failures; constructing a value has no failure path. Display never panics and never allocates.
// CEP:ASSUMES: none; the enum is total over its variants and the variant set is closed (new failure modes require a new variant plus a registry update per the design.md 0.3 completeness rule).
// CEP:COST: O(1) construction; Display is O(message length), longest message 49 bytes (MountRootMissing and NodeIndexInvalid); no allocation.
// CEP:EVIDENCE: every arm is asserted across source/kernel/civ-vfs/tests/vfs_tests.rs and source/kernel/civ-vfs/tests/vfs_table_tests.rs (one assertion per arm across the adversarial matrix).
// CEP:SECURITY: Error variants disclose no caller state beyond the classification itself (design.md CIV-REQ-009); messages are fixed strings, so an adversary learns only that a boundary rejected the input (threat model TM-2, TM-3).

//! Failure modes of the VFS model.

use core::fmt;

/// Every failure the VFS model can report.
///
/// No variant indicates a panic path; all are returned values. The set is
/// closed: new failure modes require a new variant plus a registry update
/// (design.md 0.3 completeness rule). The arms group by the layer that
/// mints them: the path grammar, the mount table, the resolver, the
/// file-descriptor table, and the permission gate.
// CEP:WHAT: The closed error taxonomy of the VFS model.
// CEP:WHY: One total error enum makes every layer failure nameable at call sites and in proofs, satisfying the bounded-failure law.
// CEP:STATUS: complete
// CEP:FAILURE: none; the type represents failures and has no failure path of its own.
// CEP:ASSUMES: none; the variant set is total over the declared failure modes.
// CEP:COST: O(1) construction; Display is O(longest message 49 bytes); no allocation.
// CEP:EVIDENCE: per-arm assertions across tests/vfs_tests.rs.
// CEP:SECURITY: Variants disclose only the rejection class, never caller state (design.md CIV-REQ-009).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum VfsError {
    /// The input path is the empty byte slice.
    PathEmpty,
    /// The input path exceeds MAX_PATH_BYTES.
    PathTooLong,
    /// The component count after normalization exceeds MAX_COMPONENTS.
    TooManyComponents,
    /// A name component exceeds NAME_MAX bytes.
    ComponentTooLong,
    /// The path or node name contains the NUL byte.
    NullByte,
    /// The path or node name contains a byte outside the component alphabet (control, backslash, or delete).
    InvalidEscape,
    /// A separator bounds an empty component that is not the leading root marker (double separator or trailing separator).
    EmptyComponent,
    /// The operation requires an absolute path and received a relative one.
    NotAbsolute,
    /// A node name is the empty slice, the current-directory marker, or the parent marker.
    InvalidName,
    /// The mount table has no free mount slot.
    MountTableFull,
    /// The mount prefix nests with an existing mount prefix (equal, ancestor, or descendant).
    MountNested,
    /// The mount root node index is outside the caller node store.
    MountRootMissing,
    /// No mount prefix covers the path.
    NoSuchMount,
    /// A path component or resolved node escapes the mount's root barrier (mount isolation, design.md 6.4).
    MountEscape,
    /// The mount is read-only and the requested mode writes.
    ReadOnlyMount,
    /// The mount forbids execution and the requested mode executes.
    NoExecMount,
    /// No child of the walked node matches the path component.
    NoSuchEntry,
    /// An intermediate path component resolved to a node that is not a directory.
    NotADirectory,
    /// A node's child list exceeds MAX_CHILDREN entries.
    TooManyChildren,
    /// A node index presented to the resolver (child link, parent link, or mount root) is outside the node array.
    NodeIndexInvalid,
    /// The parent chain from the resolved node back to the mount root revisits a node (caller data contains a cycle).
    CycleDetected,
    /// The parent chain from the resolved node exceeds TRAIL_HOP_MAX hops without reaching the mount root.
    DepthExceeded,
    /// The file-descriptor table has no free slot.
    FdTableFull,
    /// The handle is structurally invalid: nonzero tag bits or an index outside the table.
    FdForged,
    /// The handle names a vacant slot or a slot whose live generation differs.
    FdStale,
    /// The node mode bits deny the requested access for the caller's principal class.
    PermissionDenied,
    /// The caller did not present the capability class the operation kind requires.
    CapabilityMissing,
}

impl fmt::Display for VfsError {
    // CEP:WHAT: Renders each error variant as a fixed, allocation-free description.
    // CEP:WHY: Kernel diagnostics need human-readable VFS failures without heap formatting (standards 25.3.1); fixed strings keep cost bounded and deterministic and disclose nothing beyond the classification (design.md CIV-REQ-009).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; Display::fmt is total over all variants and writes into the caller-provided formatter.
    // CEP:ASSUMES: The formatter backend does not panic; guaranteed by the core::fmt contract for core formatters.
    // CEP:COST: O(length of one fixed message); longest message 49 bytes; no allocation, no locks.
    // CEP:EVIDENCE: display assertions in test_path_parse_rejects_adversarial_grammar (tests/vfs_tests.rs) and test_fd_forge_and_stale_handles_fail_closed (tests/vfs_table_tests.rs).
    // CEP:SECURITY: Fixed strings only; no caller data is interpolated.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            VfsError::PathEmpty => "path is empty",
            VfsError::PathTooLong => "path exceeds the length bound",
            VfsError::TooManyComponents => "path has too many components",
            VfsError::ComponentTooLong => "component exceeds the name length bound",
            VfsError::NullByte => "path contains the NUL byte",
            VfsError::InvalidEscape => "path byte outside the component alphabet",
            VfsError::EmptyComponent => "separator bounds an empty component",
            VfsError::NotAbsolute => "operation requires an absolute path",
            VfsError::InvalidName => "node name is not a legal name component",
            VfsError::MountTableFull => "mount table has no free slot",
            VfsError::MountNested => "mount prefix nests with an existing mount",
            VfsError::MountRootMissing => "mount root node is outside the node store",
            VfsError::NoSuchMount => "no mount covers the path",
            VfsError::MountEscape => "path escapes the mount root barrier",
            VfsError::ReadOnlyMount => "mount is read-only",
            VfsError::NoExecMount => "mount forbids execution",
            VfsError::NoSuchEntry => "no entry matches the path component",
            VfsError::NotADirectory => "intermediate component is not a directory",
            VfsError::TooManyChildren => "node child list exceeds the bound",
            VfsError::NodeIndexInvalid => "node index outside the node array",
            VfsError::CycleDetected => "parent chain revisits a node",
            VfsError::DepthExceeded => "parent chain exceeds the hop bound",
            VfsError::FdTableFull => "file-descriptor table has no free slot",
            VfsError::FdForged => "file-descriptor handle is structurally invalid",
            VfsError::FdStale => "file-descriptor handle is stale",
            VfsError::PermissionDenied => "mode bits deny the access",
            VfsError::CapabilityMissing => "required capability class not presented",
        };
        f.write_str(message)
    }
}

impl core::error::Error for VfsError {}
