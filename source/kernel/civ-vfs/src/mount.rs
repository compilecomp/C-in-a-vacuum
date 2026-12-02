// CEP:FILE: source/kernel/civ-vfs/src/mount.rs
// CEP:WHAT: The mount table: MountFlags (read-only, no-exec), the opaque MountId, the mount entry (prefix path, root node, flags, id), insertion validation (absolute prefix, root node inside the caller store, prefix non-nesting with the pure-root coexistence rule, free slot), and the deterministic longest-prefix lookup returning the winning mount plus the remaining subpath offset.
// CEP:WHY: design.md 6.2 names the mount manager and namespace manager as VFS framework components and 6.4 requires mount isolation; prefix isolation plus the longest-prefix rule make every absolute path map to exactly one mount (the design argument: any two prefixes of the same path are comparable, and comparable non-root prefixes were rejected at insertion), and the pure root mount is the namespace cover that coexists with every non-root mount the way the longest-prefix rule requires.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: insert returns NotAbsolute, MountRootMissing, MountNested, or MountTableFull and leaves the table unchanged on rejection; lookup returns NotAbsolute or NoSuchMount; neither panics.
// CEP:ASSUMES: Mount prefixes are absolute parse results; the node store length is passed to insertion as the caller's authority at that moment and re-validated by the resolver at use; mount ids are u32 and wrap after 2 to the power 32 insertions (recorded residual, mirroring the civ-proc generation counters).
// CEP:COST: insert is O(MAX_MOUNTS) with a component-wise nesting test per existing mount; lookup is O(MAX_MOUNTS) with O(prefix components) per candidate; both deterministic in table order.
// CEP:EVIDENCE: Kani harness proof_mount_longest_prefix (exact longest-prefix equality against a reference over a bounded symbolic path space); the mount table matrix in tests/vfs_table_tests.rs.
// CEP:SECURITY: The mount table is the namespace authority boundary (TM-2: mount requests are untrusted caller input): insertion rejects relative prefixes, roots outside the caller store, and prefix nesting that would make the longest-prefix winner ambiguous; the flags gate writes and execution later at the permission layer (design.md 6.4 mount isolation).

//! The mount table and its prefix isolation rules.

use crate::error::VfsError;
use crate::path::ParsedPath;

/// The maximum mounts the table carries.
// CEP:WHAT: The mount capacity bound constant.
// CEP:WHY: Fixed arrays replace allocation; the bound is the MountTableFull ceiling.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: A model bound sized for the kernel's early namespace.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: the MountTableFull arm in test_mount_insertion_rejects_nesting_and_bad_roots.
pub const MAX_MOUNTS: usize = 8;

/// The read-only mount flag bit.
// CEP:WHAT: The read-only flag bit constant.
// CEP:WHY: design.md 6.4 mount isolation includes read-only mounts; a named bit keeps the flag arithmetic inspectable.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: the ReadOnlyMount arm in test_mount_flags_reject_write_and_exec.
pub const MOUNT_READ_ONLY_BIT: u8 = 1 << 0;

/// The no-execute mount flag bit.
// CEP:WHAT: The no-execute flag bit constant.
// CEP:WHY: design.md 6.4 mount isolation includes no-exec mounts; a named bit keeps the flag arithmetic inspectable.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: the NoExecMount arm in test_mount_flags_reject_write_and_exec.
pub const MOUNT_NO_EXEC_BIT: u8 = 1 << 1;

/// An opaque mount identifier minted at insertion.
///
/// Identifiers start at one and advance per insertion; they are unique
/// within the table's lifetime until the u32 counter wraps (recorded
/// residual).
// CEP:WHAT: The opaque mount identifier newtype.
// CEP:WHY: Resolution results and integration surfaces name mounts by value; a newtype keeps the identifier from being confused with node indices.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type.
// CEP:ASSUMES: Zero is never minted, so a zero identifier is detectably not-a-mount downstream.
// CEP:COST: O(1); Copy type.
// CEP:EVIDENCE: identifier equality assertions in the mount lookup tests and the proof.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct MountId(u32);

impl MountId {
    /// The raw identifier value.
    // CEP:WHAT: Returns the raw u32 identifier.
    // CEP:WHY: Logging and integration surfaces need the wire form; the accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: identifier assertions across the mount tests.
    #[inline]
    pub const fn as_u32(self) -> u32 {
        self.0
    }
}

/// The mount flags: read-only and no-execute.
///
/// Bits above the two flag bits are dropped by `from_bits` (documented
/// truncation: unnamed bits are future extensions, design.md 0.3).
// CEP:WHAT: The mount flags bitset newtype.
// CEP:WHY: design.md 6.4 requires read-only and no-exec mounts; a masked newtype with named bits keeps flag arithmetic typed.
// CEP:STATUS: complete
// CEP:FAILURE: none; total type.
// CEP:ASSUMES: Two modeled bits; the mask is 3 bits wide worth of flags.
// CEP:COST: O(1) per operation.
// CEP:EVIDENCE: the mount flag gate tests.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct MountFlags(u8);

impl MountFlags {
    /// No flags: a read-write, executable mount.
    // CEP:WHAT: Constructs the empty flag set.
    // CEP:WHY: The default mount is unrestricted; the flag gate then adds rejections.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: compile-time fold.
    // CEP:EVIDENCE: unrestricted mount scenarios across the tests.
    #[inline]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// The read-only flag set.
    // CEP:WHAT: Constructs the read-only flag set.
    // CEP:WHY: Read-only mounts reject write-mode opens (design.md 6.4).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: compile-time fold.
    // CEP:EVIDENCE: the ReadOnlyMount arm in test_mount_flags_reject_write_and_exec.
    #[inline]
    pub const fn read_only() -> Self {
        Self(MOUNT_READ_ONLY_BIT)
    }

    /// The no-execute flag set.
    // CEP:WHAT: Constructs the no-execute flag set.
    // CEP:WHY: No-exec mounts reject execute-mode opens (design.md 6.4).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: compile-time fold.
    // CEP:EVIDENCE: the NoExecMount arm in test_mount_flags_reject_write_and_exec.
    #[inline]
    pub const fn no_exec() -> Self {
        Self(MOUNT_NO_EXEC_BIT)
    }

    /// Wraps raw bits, dropping bits above the modeled flags.
    // CEP:WHAT: Constructs the flag set from raw bits with a documented mask.
    // CEP:WHY: Mount requests arrive as flags from callers (TM-2); the mask is total and the truncation is the documented contract.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function (unnamed bits drop, by documented design).
    // CEP:ASSUMES: Unnamed bits are future extensions, not caller intent.
    // CEP:COST: O(1); one AND.
    // CEP:EVIDENCE: flag round-trip assertions in the mount flag tests.
    #[inline]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits & (MOUNT_READ_ONLY_BIT | MOUNT_NO_EXEC_BIT))
    }

    /// True when the read-only flag is set.
    // CEP:WHAT: Reports the read-only flag.
    // CEP:WHY: The mount-flag gate reads one named bit.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: the ReadOnlyMount arm.
    #[inline]
    pub const fn is_read_only(self) -> bool {
        self.0 & MOUNT_READ_ONLY_BIT != 0
    }

    /// True when the no-execute flag is set.
    // CEP:WHAT: Reports the no-execute flag.
    // CEP:WHY: The mount-flag gate reads one named bit.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: the NoExecMount arm.
    #[inline]
    pub const fn is_no_exec(self) -> bool {
        self.0 & MOUNT_NO_EXEC_BIT != 0
    }
}

/// One mount entry: prefix, root node, flags, and identifier.
// CEP:WHAT: The mount entry structure.
// CEP:WHY: design.md 6.2's mount manager maps a namespace prefix onto a store root with flags; one plain-data entry with accessors keeps the table inspectable.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type created only by the checked insertion.
// CEP:ASSUMES: The prefix is an absolute parse result validated at insertion.
// CEP:COST: O(1) accessors; the entry is the size of a ParsedPath.
// CEP:EVIDENCE: mount table tests across the matrix.
// CEP:SECURITY: Entries are minted only through insert's validation path (TM-2).
#[derive(Clone, Copy, Debug)]
pub struct Mount {
    prefix: ParsedPath,
    root: u32,
    flags: MountFlags,
    id: MountId,
}

impl Mount {
    /// The mount's namespace prefix (an absolute parse result).
    // CEP:WHAT: Borrows the mount prefix.
    // CEP:WHY: Lookup consumers and the proof compare prefixes; the accessor keeps the field private.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Validated at insertion.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: prefix-match assertions in proof_mount_longest_prefix.
    #[inline]
    pub fn prefix(&self) -> &ParsedPath {
        &self.prefix
    }

    /// The mount's root node index.
    // CEP:WHAT: Returns the mount root node index.
    // CEP:WHY: The resolver starts the walk here and re-validates the index against the live node array.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Validated against the store length at insertion; the store may change before resolution.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: the NodeIndexInvalid arm for shrunk arrays in test_resolver_rejects_forged_indices_and_cycles.
    #[inline]
    pub const fn root(&self) -> u32 {
        self.root
    }

    /// The mount's flags.
    // CEP:WHAT: Returns the mount flags.
    // CEP:WHY: The permission layer gates write and execute modes against the flags.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Masked at construction.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: the mount flag gate tests.
    #[inline]
    pub const fn flags(&self) -> MountFlags {
        self.flags
    }

    /// The mount's identifier.
    // CEP:WHAT: Returns the mount identifier.
    // CEP:WHY: Resolution trails name the winning mount by identifier.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Minted at insertion.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: trail assertions in the resolver tests.
    #[inline]
    pub const fn id(&self) -> MountId {
        self.id
    }
}

/// The result of a successful lookup: the winning mount and the subpath.
// CEP:WHAT: The mount lookup result structure.
// CEP:WHY: The resolver consumes the winning mount plus where the remaining components start; one borrowed struct carries both without copying the prefix.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type produced by lookup.
// CEP:ASSUMES: sub_offset is the winning prefix's component count, at most the path's component count.
// CEP:COST: O(1) construction; a borrow and two counters.
// CEP:EVIDENCE: offset and count assertions in test_mount_lookup_selects_longest_prefix_exactly.
#[derive(Clone, Debug)]
pub struct MountLookup<'a> {
    /// The winning mount (the longest matching prefix).
    pub mount: &'a Mount,
    /// The path component index where the subpath below the mount starts.
    pub sub_offset: usize,
    /// The number of path components below the mount prefix.
    pub sub_count: usize,
}

/// The bounded mount table.
// CEP:WHAT: The mount table over a fixed entry array with a wrapping identifier counter.
// CEP:WHY: design.md 6.2's mount manager is the namespace authority: insertion validation (prefix isolation, root existence) plus the deterministic longest-prefix lookup make the path-to-mount mapping total and single-valued for absolute paths.
// CEP:STATUS: complete
// CEP:FAILURE: insert and lookup return typed errors and leave the table unchanged on rejection; no panic paths.
// CEP:ASSUMES: Single-owner (not Sync/Send beyond the structure's autotraits); the pure root mount may coexist with any non-root mount (the namespace cover), while non-root prefixes are pairwise non-nesting.
// CEP:COST: insert and lookup are O(MAX_MOUNTS); new is O(MAX_MOUNTS) once.
// CEP:EVIDENCE: Kani harness proof_mount_longest_prefix; the mount matrix in tests/vfs_table_tests.rs.
// CEP:SECURITY: Mount requests are untrusted (TM-2): relative prefixes, out-of-store roots, and ambiguous nesting are rejected at insertion.
#[derive(Clone, Debug)]
pub struct MountTable {
    mounts: [Option<Mount>; MAX_MOUNTS],
    next_id: u32,
}

impl MountTable {
    /// An empty mount table; identifiers mint from one.
    // CEP:WHAT: Constructs the empty mount table.
    // CEP:WHY: The caller owns the table lifecycle; the initial state has no mounts and the identifier counter at one.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Zero identifiers are never minted.
    // CEP:COST: O(MAX_MOUNTS) initialization.
    // CEP:EVIDENCE: table construction across the tests and the proof.
    pub fn new() -> Self {
        Self {
            mounts: [None; MAX_MOUNTS],
            next_id: 1,
        }
    }

    /// Inserts a mount after validating the prefix, root, and isolation.
    ///
    /// The isolation rule: a non-root prefix must not be equal to,
    /// an ancestor of, or a descendant of any other non-root prefix
    /// (comparable prefixes would make the longest-prefix winner
    /// ambiguous or shadowed); the pure root prefix is the namespace
    /// cover and coexists with every non-root prefix, while a second
    /// pure root is a duplicate and rejected. The root node index must
    /// be inside the caller's node store at insertion time.
    // CEP:ID: CS-d163
    // CEP:WHAT: Validates and inserts one mount entry, minting its identifier.
    // CEP:WHY: design.md 6.2's mount manager and 6.4's mount isolation: the insertion gate is where namespace authority is granted, so every ambiguous or dangling configuration is rejected before it can affect a lookup (threat model TM-2: mount requests are untrusted).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns NotAbsolute, MountRootMissing, MountNested, or MountTableFull; the table is unchanged on every rejection; never panics.
    // CEP:ASSUMES: node_count is the caller's store length at insertion; the resolver re-validates the root against the live array; the identifier counter wraps after 2 to the power 32 insertions (recorded residual).
    // CEP:COST: O(MAX_MOUNTS) with one component-wise nesting test per occupied slot; deterministic in slot order.
    // CEP:EVIDENCE: test_mount_insertion_rejects_nesting_and_bad_roots; Kani harness proof_mount_longest_prefix (the table it builds).
    // CEP:SECURITY: Prefix isolation prevents mount shadowing ambiguity; the root-existence check keeps dangling mounts out of the namespace (TM-2, design.md 6.4).
    pub fn insert(
        &mut self,
        prefix: &ParsedPath,
        root_node: u32,
        node_count: usize,
        flags: MountFlags,
    ) -> Result<MountId, VfsError> {
        if !prefix.is_absolute() {
            return Err(VfsError::NotAbsolute);
        }
        if root_node as usize >= node_count {
            return Err(VfsError::MountRootMissing);
        }
        for mount in self.mounts.iter().flatten() {
            if prefixes_nest(prefix, mount.prefix()) {
                return Err(VfsError::MountNested);
            }
        }
        match self.free_slot() {
            Some(slot) => {
                let id = MountId(self.next_id);
                self.next_id = self.next_id.wrapping_add(1);
                self.mounts[slot] = Some(Mount {
                    prefix: *prefix,
                    root: root_node,
                    flags,
                    id,
                });
                Ok(id)
            }
            None => Err(VfsError::MountTableFull),
        }
    }

    /// Finds the longest-prefix mount for an absolute path.
    ///
    /// Deterministic: at most one non-root prefix can match a given
    /// path (two matching prefixes would be comparable, and comparable
    /// non-root prefixes were rejected at insertion), so the longest
    /// match is the unique longest and ties are impossible. The pure
    /// root mount matches every absolute path and loses every contest
    /// against a longer non-root match.
    // CEP:ID: CS-d164
    // CEP:WHAT: Resolves an absolute path to the unique longest-prefix mount plus the subpath offset.
    // CEP:WHY: design.md 6.2's namespace manager: the lookup is the path-to-mount mapping every resolution starts from; the uniqueness argument above is why the result is deterministic without tie-breaking rules.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns NotAbsolute for relative paths and NoSuchMount when no prefix covers the path; never panics; the table is not modified.
    // CEP:ASSUMES: Prefixes were validated at insertion; the component-wise match treats the pure root as the universal absolute match.
    // CEP:COST: O(MAX_MOUNTS) with O(prefix components) per occupied slot; deterministic in slot order.
    // CEP:EVIDENCE: Kani harness proof_mount_longest_prefix (exact equality with an independent reference over a bounded symbolic path space); test_mount_lookup_selects_longest_prefix_exactly.
    // CEP:SECURITY: Relative paths never touch the namespace (fail closed); uncovered paths fail closed with NoSuchMount (TM-2).
    pub fn lookup<'a>(&'a self, path: &ParsedPath) -> Result<MountLookup<'a>, VfsError> {
        if !path.is_absolute() {
            return Err(VfsError::NotAbsolute);
        }
        let mut best: Option<&Mount> = None;
        for mount in self.mounts.iter().flatten() {
            if prefix_matches(mount.prefix(), path) {
                let longer = match best {
                    Some(current) => {
                        mount.prefix().component_count() > current.prefix().component_count()
                    }
                    None => true,
                };
                if longer {
                    best = Some(mount);
                }
            }
        }
        match best {
            Some(mount) => {
                let sub_offset = mount.prefix().component_count();
                Ok(MountLookup {
                    mount,
                    sub_offset,
                    sub_count: path.component_count() - sub_offset,
                })
            }
            None => Err(VfsError::NoSuchMount),
        }
    }

    /// The first free slot index, or None when the table is full.
    // CEP:WHAT: Scans for the first vacant mount slot.
    // CEP:WHY: Insertion places new mounts in deterministic slot order; the scan is the table's capacity authority.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; returns None when full.
    // CEP:ASSUMES: none.
    // CEP:COST: O(MAX_MOUNTS).
    // CEP:EVIDENCE: the MountTableFull arm in the insertion tests.
    fn free_slot(&self) -> Option<usize> {
        (0..MAX_MOUNTS).find(|&slot| self.mounts[slot].is_none())
    }
}

impl Default for MountTable {
    // CEP:WHAT: Constructs the default (empty) mount table.
    // CEP:WHY: The Default trait keeps the no-argument constructor idiomatic for the type.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; delegates to new.
    // CEP:ASSUMES: none.
    // CEP:COST: same as new.
    // CEP:EVIDENCE: construction across the tests.
    fn default() -> Self {
        Self::new()
    }
}

/// Reports whether two mount prefixes nest (are comparable).
// CEP:WHAT: Decides the prefix isolation relation for two absolute prefixes.
// CEP:WHY: Comparable non-root prefixes would make the longest-prefix winner ambiguous or shadowed; the pure root is the namespace cover and only nests with itself, which is the duplicate case.
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate over absolute prefixes.
// CEP:ASSUMES: Both prefixes are absolute (insertion checks this first).
// CEP:COST: O(smaller component count).
// CEP:EVIDENCE: the nesting arms in test_mount_insertion_rejects_nesting_and_bad_roots.
fn prefixes_nest(new: &ParsedPath, existing: &ParsedPath) -> bool {
    if new.is_root() || existing.is_root() {
        return new == existing;
    }
    new.starts_with(existing) || existing.starts_with(new)
}

/// Reports whether a mount prefix covers a path.
// CEP:WHAT: Decides the lookup match relation for one prefix against an absolute path.
// CEP:WHY: The pure root matches every absolute path (the namespace cover); every other prefix matches by component-wise containment.
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate.
// CEP:ASSUMES: The path is absolute (lookup checks this first).
// CEP:COST: O(prefix component count).
// CEP:EVIDENCE: Kani harness proof_mount_longest_prefix.
fn prefix_matches(prefix: &ParsedPath, path: &ParsedPath) -> bool {
    if prefix.is_root() {
        return true;
    }
    path.starts_with(prefix)
}
