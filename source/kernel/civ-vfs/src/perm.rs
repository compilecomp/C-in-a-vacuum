// CEP:FILE: source/kernel/civ-vfs/src/perm.rs
// CEP:WHAT: The permission gate: ModeBits (the nine owner/group/other read/write/execute permission bits), PrincipalClass, AccessKind, the capability-class model (CapabilityClass, CapabilitySet, and the operation-kind requirement mapping), the default-deny mode-plus-capability decision, the mount-flag gate, and the composite open gate.
// CEP:WHY: design.md 6.4 requires file permissions and design.md 9.1 requires capability validation; the gate is deny-by-default with two independent checks that must both pass (the mode bits for the caller's principal class and the capability class for the operation kind), the requirement is derived from the operation-kind enum so a caller cannot forge the requirement, and the real principal identity source and the access-control-engine label integration are the declared CEP-137 and CEP-136 tickets.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: check_access returns PermissionDenied (mode bits deny) or CapabilityMissing (mode grants, capability absent); check_mount_flags returns ReadOnlyMount or NoExecMount; check_open aggregates the three gates; every function is total over its full input space with no panic.
// CEP:ASSUMES: The principal class arrives classified by the caller (the civ-proc credentials integration is ticket CEP-137); mode bits above the nine permission bits and capability bits above the three classes are dropped by documented masks; the required capability class is derived from the AccessKind enum, never taken from the caller.
// CEP:COST: O(1) per decision; a shift, a mask, and two comparisons per check; no allocation.
// CEP:EVIDENCE: Kani harness proof_permission_default_deny (the grant iff-condition against an independent reference over the full symbolic mode, class, kind, and capability space); the permission matrix in tests/vfs_table_tests.rs.
// CEP:SECURITY: Permission requests are untrusted (TM-2): the gate grants exactly when the class bits grant the access and the capability bit is presented; the LSM/label integration (civ-ac) and the capability-bit mapping to civ-capability Rights are the declared CEP-136 integration.

//! The mode-bits and capability-class permission gate.

use crate::error::VfsError;
use crate::fd::OpenMode;
use crate::mount::MountFlags;

/// The owner-class shift: owner bits occupy the top class triple.
// CEP:WHAT: The owner class shift constant.
// CEP:WHY: The POSIX-mode layout (owner, group, other triples) is defined by named shifts (Law 7) shared by the gate and the proof reference.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Bits 8..=6 are the owner triple.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_permission_default_deny reference arithmetic.
pub const MODE_OWNER_SHIFT: u16 = 6;

/// The group-class shift: group bits occupy the middle class triple.
// CEP:WHAT: The group class shift constant.
// CEP:WHY: Named shift per the POSIX layout.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Bits 5..=3 are the group triple.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_permission_default_deny reference arithmetic.
pub const MODE_GROUP_SHIFT: u16 = 3;

/// The other-class shift: other bits occupy the bottom class triple.
// CEP:WHAT: The other class shift constant.
// CEP:WHY: Named shift per the POSIX layout.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Bits 2..=0 are the other triple.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_permission_default_deny reference arithmetic.
pub const MODE_OTHER_SHIFT: u16 = 0;

/// The read bit within a class triple.
// CEP:WHAT: The read bit constant.
// CEP:WHY: Named bit per the POSIX layout.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: the permission matrix.
pub const MODE_READ_BIT: u16 = 1 << 2;

/// The write bit within a class triple.
// CEP:WHAT: The write bit constant.
// CEP:WHY: Named bit per the POSIX layout.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: the permission matrix.
pub const MODE_WRITE_BIT: u16 = 1 << 1;

/// The execute bit within a class triple.
// CEP:WHAT: The execute bit constant.
// CEP:WHY: Named bit per the POSIX layout.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: the permission matrix.
pub const MODE_EXEC_BIT: u16 = 1;

/// The nine permission bits; bits above this mask are dropped.
// CEP:WHAT: The mode mask constant.
// CEP:WHY: The permission bits are the modeled mode; the mask documents the truncation of future extension bits (design.md 0.3).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Bits above the mask are not caller intent.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: ModeBits round-trip tests; the proof's full symbolic u16 space.
pub const MODE_PERMISSION_MASK: u16 = 0o777;

/// The caller's relationship to the node.
// CEP:WHAT: The principal class enum.
// CEP:WHY: design.md 6.4's permission model selects the mode triple by the caller's relationship; the class is classified upstream (civ-proc credentials, ticket CEP-137) so the gate is a pure decision.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type.
// CEP:ASSUMES: The classification happens outside this crate (the gate never derives it from identifiers).
// CEP:COST: O(1); fieldless enum.
// CEP:EVIDENCE: the permission matrix over all three classes.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum PrincipalClass {
    /// The caller is the node's owner.
    Owner,
    /// The caller is in the node's group.
    Group,
    /// The caller is neither owner nor group.
    Other,
}

/// The requested access kind.
// CEP:WHAT: The access kind enum.
// CEP:WHY: The mode check and the capability requirement are both keyed by the operation kind; an enum (not a caller bit) is what makes the requirement unforgeable (threat model TM-2).
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type.
// CEP:ASSUMES: none.
// CEP:COST: O(1); fieldless enum.
// CEP:EVIDENCE: the permission matrix over all three kinds.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum AccessKind {
    /// Read access.
    Read,
    /// Write access.
    Write,
    /// Execute or search access.
    Execute,
}

/// The mode-bits newtype over the nine permission bits.
// CEP:WHAT: The mode bits newtype.
// CEP:WHY: design.md 6.4 file permissions: one masked, total type makes every class/kind decision a shift and a mask instead of scattered flag logic.
// CEP:STATUS: complete
// CEP:FAILURE: none; total type.
// CEP:ASSUMES: Bits above the mask are future extensions (documented truncation at from_raw).
// CEP:COST: O(1) per operation; Copy type.
// CEP:EVIDENCE: the permission matrix; proof_permission_default_deny.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ModeBits(u16);

impl ModeBits {
    /// Wraps raw mode bits, dropping bits above the permission mask.
    // CEP:WHAT: Constructs mode bits from a raw u16 with a documented mask.
    // CEP:WHY: Node modes arrive as raw caller data (TM-2); the mask is total and the truncation is the documented contract.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function (unnamed bits drop, by documented design).
    // CEP:ASSUMES: Unnamed bits are future extension bits.
    // CEP:COST: O(1); one AND.
    // CEP:EVIDENCE: round-trip assertions; the proof's full symbolic u16 space.
    #[inline]
    pub const fn from_raw(raw: u16) -> Self {
        Self(raw & MODE_PERMISSION_MASK)
    }

    /// The raw mode bits after masking.
    // CEP:WHAT: Returns the raw masked mode bits.
    // CEP:WHY: Node serialization and the witness comparisons need the wire form.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: node mode assertions across the tests.
    #[inline]
    pub const fn as_raw(self) -> u16 {
        self.0
    }

    /// True when the class triple grants the access kind.
    // CEP:WHAT: Decides one class-and-kind mode grant.
    // CEP:WHY: The default-deny mode check reduces to this single shift-mask comparison; one definition keeps the layout in one place.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate.
    // CEP:ASSUMES: The class was classified upstream.
    // CEP:COST: O(1); one shift, one AND, one comparison.
    // CEP:EVIDENCE: proof_permission_default_deny (the iff-condition over the full symbolic space).
    pub const fn class_allows(self, class: PrincipalClass, kind: AccessKind) -> bool {
        let shift = class_shift(class);
        let bit = kind_bit(kind);
        (self.0 >> shift) & bit == bit
    }
}

/// The read capability class bit.
// CEP:WHAT: The read capability class bit constant.
// CEP:WHY: design.md 9.1's capability representation maps onto the VFS gate as a class bitset; named bits keep the mapping to civ-capability's RIGHT_READ inspectable (ticket CEP-136).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: the permission matrix.
pub const CAP_FS_READ_BIT: u8 = 1 << 0;

/// The write capability class bit.
// CEP:WHAT: The write capability class bit constant.
// CEP:WHY: Maps onto civ-capability's RIGHT_WRITE at the CEP-136 integration; named bit here.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: the permission matrix.
pub const CAP_FS_WRITE_BIT: u8 = 1 << 1;

/// The execute capability class bit.
// CEP:WHAT: The execute capability class bit constant.
// CEP:WHY: Maps onto civ-capability's RIGHT_EXECUTE at the CEP-136 integration; named bit here.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: the permission matrix.
pub const CAP_FS_EXEC_BIT: u8 = 1 << 2;

/// The filesystem capability classes.
// CEP:WHAT: The capability class enum.
// CEP:WHY: The gate requires a class derived from the operation-kind enum so a caller cannot present or imply the requirement (TM-2, TM-3); the class set is the declared mapping surface to civ-capability Rights (CEP-136).
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type.
// CEP:ASSUMES: Three modeled classes.
// CEP:COST: O(1); fieldless enum.
// CEP:EVIDENCE: the permission matrix over all three classes.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum CapabilityClass {
    /// Capability to read filesystem objects.
    FsRead,
    /// Capability to write filesystem objects.
    FsWrite,
    /// Capability to execute or search filesystem objects.
    FsExecute,
}

/// The presented capability-class set.
///
/// Bits above the three class bits are dropped by `from_bits`
/// (documented truncation). The *requirement* is never a caller bit:
/// it is derived from the [`AccessKind`] by
/// [`required_capability`], so presenting a set cannot change what an
/// operation requires.
// CEP:WHAT: The capability-class bitset newtype.
// CEP:WHY: design.md 9.1's capability validation at the VFS boundary: the caller presents a class set, the gate computes the required class from the operation kind, and the two never mix (TM-2).
// CEP:STATUS: complete
// CEP:FAILURE: none; total type.
// CEP:ASSUMES: The set arrives from the capability-table integration (CEP-136); unnamed bits are future extensions.
// CEP:COST: O(1) per operation; Copy type.
// CEP:EVIDENCE: the permission matrix; proof_permission_default_deny.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct CapabilitySet(u8);

impl CapabilitySet {
    /// The empty set: no capability presented.
    // CEP:WHAT: Constructs the empty capability set.
    // CEP:WHY: The deny-by-default zero point: an empty set grants nothing even when the mode bits do.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: compile-time fold.
    // CEP:EVIDENCE: the CapabilityMissing arm across the matrix.
    #[inline]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// The full set over the modeled classes.
    // CEP:WHAT: Constructs the full capability set.
    // CEP:WHY: Happy-path scenarios compose from the named classes; the set stays synchronized with the modeled classes.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Composed from the named class bits.
    // CEP:COST: compile-time fold.
    // CEP:EVIDENCE: the allow arms of the permission matrix.
    #[inline]
    pub const fn all() -> Self {
        Self(CAP_FS_READ_BIT | CAP_FS_WRITE_BIT | CAP_FS_EXEC_BIT)
    }

    /// Wraps raw bits, dropping bits above the modeled classes.
    // CEP:WHAT: Constructs the set from raw bits with a documented mask.
    // CEP:WHY: Capability sets arrive as caller data (TM-2); the mask is total and the truncation is documented.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function (unnamed bits drop, by documented design).
    // CEP:ASSUMES: Unnamed bits are future extension bits.
    // CEP:COST: O(1); one AND.
    // CEP:EVIDENCE: the proof's full symbolic u8 space.
    #[inline]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits & (CAP_FS_READ_BIT | CAP_FS_WRITE_BIT | CAP_FS_EXEC_BIT))
    }

    /// True when the set holds the class.
    // CEP:WHAT: Reports membership of one class.
    // CEP:WHY: The gate's capability check is this single membership test against the derived requirement.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one AND.
    // CEP:EVIDENCE: proof_permission_default_deny.
    #[inline]
    pub const fn contains(self, class: CapabilityClass) -> bool {
        self.0 & class_bit(class) != 0
    }
}

/// The capability class an access kind requires.
// CEP:WHAT: Maps an access kind to its required capability class.
// CEP:WHY: The requirement must be derived from the operation, not presented by the caller (TM-2); one total mapping keeps the requirement set closed.
// CEP:STATUS: complete
// CEP:FAILURE: none; total function.
// CEP:ASSUMES: The mapping is one-to-one over the modeled kinds.
// CEP:COST: O(1); a discriminant match.
// CEP:EVIDENCE: the permission matrix; proof_permission_default_deny.
pub const fn required_capability(kind: AccessKind) -> CapabilityClass {
    match kind {
        AccessKind::Read => CapabilityClass::FsRead,
        AccessKind::Write => CapabilityClass::FsWrite,
        AccessKind::Execute => CapabilityClass::FsExecute,
    }
}

/// The default-deny mode-plus-capability decision.
///
/// Grants exactly when both independent checks pass: the caller's
/// principal class triple in the mode bits grants the access kind, and
/// the presented capability set holds the class the kind requires. The
/// mode check runs first, so a mode denial reports
/// [`VfsError::PermissionDenied`] and a mode grant without the
/// capability reports [`VfsError::CapabilityMissing`].
// CEP:WHAT: Decides one access request under the mode bits and the capability requirement.
// CEP:WHY: design.md 6.4 file permissions plus 9.1 capability validation: the two checks are independent and both must pass, which is the deny-by-default contract the Kani harness pins as an iff over the full symbolic input space.
// CEP:STATUS: complete
// CEP:FAILURE: Returns PermissionDenied or CapabilityMissing; never panics; the function is total over every mode, class, kind, and capability input.
// CEP:ASSUMES: The principal class was classified upstream (CEP-137); the capability set arrives from the capability integration (CEP-136).
// CEP:COST: O(1); one shift-mask comparison and one membership test.
// CEP:EVIDENCE: Kani harness proof_permission_default_deny; the permission matrix in tests/vfs_table_tests.rs.
// CEP:SECURITY: Permission requests are untrusted (TM-2): nothing a caller presents can lower the requirement or bypass the mode check.
pub fn check_access(
    mode: ModeBits,
    class: PrincipalClass,
    kind: AccessKind,
    caps: CapabilitySet,
) -> Result<(), VfsError> {
    if !mode.class_allows(class, kind) {
        return Err(VfsError::PermissionDenied);
    }
    if !caps.contains(required_capability(kind)) {
        return Err(VfsError::CapabilityMissing);
    }
    Ok(())
}

/// The mount-flag gate for an open mode.
// CEP:WHAT: Decides whether a mount's flags permit an open mode.
// CEP:WHY: design.md 6.4 mount isolation: read-only mounts reject write opens and no-exec mounts reject execute opens, independently of the mode bits.
// CEP:STATUS: complete
// CEP:FAILURE: Returns ReadOnlyMount or NoExecMount; never panics; total function.
// CEP:ASSUMES: The flags were masked at construction.
// CEP:COST: O(1); two bit tests.
// CEP:EVIDENCE: the ReadOnlyMount and NoExecMount arms in test_mount_flags_reject_write_and_exec.
// CEP:SECURITY: Mount flags are namespace authority; the gate is pure (TM-2).
pub fn check_mount_flags(flags: MountFlags, mode: OpenMode) -> Result<(), VfsError> {
    if flags.is_read_only() && mode.has_write() {
        return Err(VfsError::ReadOnlyMount);
    }
    if flags.is_no_exec() && mode.has_execute() {
        return Err(VfsError::NoExecMount);
    }
    Ok(())
}

/// The composite open gate: mount flags, then mode bits and capability.
///
/// For each kind the open mode carries, the mode-bits check and the
/// capability check run under the caller's principal class; an empty
/// open mode carries no kinds and passes the per-kind gates (the mount
/// flags still apply).
// CEP:WHAT: Aggregates the mount-flag and per-kind permission gates for one open request.
// CEP:WHY: design.md 6.2's file handle manager opens through the permission manager (6.4); one composite entry point gives the integration a single call that applies every gate in a deterministic order.
// CEP:STATUS: complete
// CEP:FAILURE: Returns the first failing gate's error in a fixed order (mount flags, read, write, execute); never panics.
// CEP:ASSUMES: Same as check_access and check_mount_flags.
// CEP:COST: O(1); at most four gate evaluations.
// CEP:EVIDENCE: the composite open scenario in test_vfs_composite_open_read_close_succeeds and the attack pipeline test.
// CEP:SECURITY: The composite preserves deny-by-default: one denied kind denies the open (TM-2).
pub fn check_open(
    mode: ModeBits,
    class: PrincipalClass,
    open: OpenMode,
    caps: CapabilitySet,
    mount: MountFlags,
) -> Result<(), VfsError> {
    check_mount_flags(mount, open)?;
    if open.has_read() {
        check_access(mode, class, AccessKind::Read, caps)?;
    }
    if open.has_write() {
        check_access(mode, class, AccessKind::Write, caps)?;
    }
    if open.has_execute() {
        check_access(mode, class, AccessKind::Execute, caps)?;
    }
    Ok(())
}

/// The class shift for the mode layout.
// CEP:WHAT: Maps a principal class to its mode triple shift.
// CEP:WHY: The layout is defined by the named shift constants; one mapping keeps the class order inspectable.
// CEP:STATUS: complete
// CEP:FAILURE: none; total function.
// CEP:ASSUMES: none.
// CEP:COST: O(1); a discriminant match.
// CEP:EVIDENCE: the permission matrix; the proof reference arithmetic.
const fn class_shift(class: PrincipalClass) -> u16 {
    match class {
        PrincipalClass::Owner => MODE_OWNER_SHIFT,
        PrincipalClass::Group => MODE_GROUP_SHIFT,
        PrincipalClass::Other => MODE_OTHER_SHIFT,
    }
}

/// The kind bit within a class triple.
// CEP:WHAT: Maps an access kind to its bit within a mode triple.
// CEP:WHY: The layout is defined by the named kind bits; one mapping keeps the bit order inspectable.
// CEP:STATUS: complete
// CEP:FAILURE: none; total function.
// CEP:ASSUMES: none.
// CEP:COST: O(1); a discriminant match.
// CEP:EVIDENCE: the permission matrix; the proof reference arithmetic.
const fn kind_bit(kind: AccessKind) -> u16 {
    match kind {
        AccessKind::Read => MODE_READ_BIT,
        AccessKind::Write => MODE_WRITE_BIT,
        AccessKind::Execute => MODE_EXEC_BIT,
    }
}

/// The bit for one capability class.
// CEP:WHAT: Maps a capability class to its bit in the presented set.
// CEP:WHY: Membership and the requirement derivation share the named bits; one mapping keeps the class order inspectable.
// CEP:STATUS: complete
// CEP:FAILURE: none; total function.
// CEP:ASSUMES: none.
// CEP:COST: O(1); a discriminant match.
// CEP:EVIDENCE: the permission matrix; the proof reference arithmetic.
const fn class_bit(class: CapabilityClass) -> u8 {
    match class {
        CapabilityClass::FsRead => CAP_FS_READ_BIT,
        CapabilityClass::FsWrite => CAP_FS_WRITE_BIT,
        CapabilityClass::FsExecute => CAP_FS_EXEC_BIT,
    }
}
