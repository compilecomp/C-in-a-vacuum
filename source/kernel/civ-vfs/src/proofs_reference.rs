// CEP:FILE: source/kernel/civ-vfs/src/proofs_reference.rs
// CEP:WHAT: The independent reference models for the Kani harnesses: the path-grammar classifier (byte alphabet, trailing-separator shape, component split and counting), the permission-grant predicate over the documented bit layout, and the fixed-mount-table longest-prefix oracle, each reimplemented from the documented contracts rather than calling the implementation under test.
// CEP:WHY: An exactness proof (accept iff the grammar accepts; grant iff the bits grant) is only evidence when the oracle is derived independently from the documented constants, so the harnesses compare the shipped functions against these reimplementations; sharing the named constants keeps the layouts honest while the control flow stays separate.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: The classifiers are total over their input domains and return Option values (None means the reference accepts); they are proof-internal and excluded from non-Kani builds.
// CEP:ASSUMES: The reference consumes only inputs the harnesses validated (non-empty slices for the component split); the shared constants are the documented grammar and bit layouts.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: the harnesses in source/kernel/civ-vfs/src/proofs.rs compare against these functions.
// CEP:SECURITY: none; proof-internal oracle code.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-vfs --harness proof_<name>
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: The oracles re-derive the documented classifications with independent control flow over the same named constants; they are bounded by the same harness bounds as the functions under test.
// CEP:FV-AXIOMS: none
//! Independent reference models for the Kani harnesses.
//!
//! Each function here reimplements a documented contract (the path
//! grammar, the permission bit layout, the fixed proof mount table's
//! longest-prefix rule) without calling the implementation under test,
//! so a harness equality assertion is real evidence, not a tautology.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::error::VfsError;
use crate::path::{
    ParsedPath, BACKSLASH_BYTE, CONTROL_LIMIT, CURRENT_DIR, DEL_BYTE, MAX_COMPONENTS,
    MAX_PATH_BYTES, NAME_MAX, NUL_BYTE, PARENT_DIR, PATH_SEPARATOR,
};
use crate::perm::{
    AccessKind, PrincipalClass, CAP_FS_EXEC_BIT, CAP_FS_READ_BIT, CAP_FS_WRITE_BIT, MODE_EXEC_BIT,
    MODE_GROUP_SHIFT, MODE_OTHER_SHIFT, MODE_OWNER_SHIFT, MODE_READ_BIT, MODE_WRITE_BIT,
};

/// The mount identifier the proof table mints for the root mount.
// CEP:WHAT: The proof root mount identifier constant.
// CEP:WHY: The fixed mount table of the longest-prefix harness inserts the root first, so its identifier is one; the oracle and the harness share the constant.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Insertion order root, alpha, beta in the harness.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_mount_longest_prefix.
pub(crate) const ROOT_MOUNT_ID: u32 = 1;

/// The mount identifier the proof table mints for the /a mount.
// CEP:WHAT: The proof alpha mount identifier constant.
// CEP:WHY: Shared between the harness table setup and the oracle.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Inserted second.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_mount_longest_prefix.
pub(crate) const ALPHA_MOUNT_ID: u32 = 2;

/// The mount identifier the proof table mints for the /b mount.
// CEP:WHAT: The proof beta mount identifier constant.
// CEP:WHY: Shared between the harness table setup and the oracle.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Inserted third.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_mount_longest_prefix.
pub(crate) const BETA_MOUNT_ID: u32 = 3;

/// The component count of the non-root proof mount prefixes.
// CEP:WHAT: The proof non-root prefix depth constant.
// CEP:WHY: Both non-root prefixes are one component deep; the oracle's subpath offset for them is this constant.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Prefixes /a and /b parse to exactly one component.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_mount_longest_prefix.
pub(crate) const PREFIX_COMPONENTS: usize = 1;

/// The name of the alpha proof mount prefix.
// CEP:WHAT: The alpha prefix name constant.
// CEP:WHY: The oracle matches the first path component against this name.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_mount_longest_prefix.
pub(crate) const ALPHA_PREFIX_NAME: &[u8] = b"a";

/// The name of the beta proof mount prefix.
// CEP:WHAT: The beta prefix name constant.
// CEP:WHY: The oracle matches the first path component against this name.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_mount_longest_prefix.
pub(crate) const BETA_PREFIX_NAME: &[u8] = b"b";

/// The reference grammar classifier: None accepts, Some rejects.
// CEP:WHAT: Reimplements the documented path grammar check order independently.
// CEP:WHY: The exact-classification property needs an oracle that walks the documented order (empty, length, byte alphabet, trailing separator, component split) with control flow separate from the parser.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over every slice (empty slices return the PathEmpty classification).
// CEP:ASSUMES: The grammar constants are the documented ones.
// CEP:COST: O(path length), same shape as the parser.
// CEP:EVIDENCE: proof_path_parse_fail_closed asserts exact equality with the parser's decision.
pub(crate) fn reference_error(path: &[u8]) -> Option<VfsError> {
    if path.is_empty() {
        return Some(VfsError::PathEmpty);
    }
    if path.len() > MAX_PATH_BYTES {
        return Some(VfsError::PathTooLong);
    }
    reference_byte_error(path)
        .or_else(|| reference_shape_error(path))
        .or_else(|| reference_component_error(path))
}

/// The reference byte-alphabet scan.
// CEP:WHAT: Finds the first offending byte and classifies it (NUL first).
// CEP:WHY: The parser classifies the first offending byte left to right with NUL winning over the other rejected bytes; the oracle mirrors that order.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over every slice.
// CEP:ASSUMES: Non-empty input (the caller checked).
// CEP:COST: O(path length).
// CEP:EVIDENCE: proof_path_parse_fail_closed.
fn reference_byte_error(path: &[u8]) -> Option<VfsError> {
    let offender = path.iter().copied().find(|byte| offending_byte(*byte));
    if let Some(byte) = offender {
        if byte == NUL_BYTE {
            return Some(VfsError::NullByte);
        }
        return Some(VfsError::InvalidEscape);
    }
    None
}

/// The reference trailing-separator shape check.
// CEP:WHAT: Rejects a trailing separator on paths longer than one byte.
// CEP:WHY: The grammar's empty-component rule covers the trailing separator case; the oracle mirrors the shape check.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over every slice.
// CEP:ASSUMES: Non-empty input (the caller checked).
// CEP:COST: O(1).
// CEP:EVIDENCE: proof_path_parse_fail_closed.
fn reference_shape_error(path: &[u8]) -> Option<VfsError> {
    if path.len() > 1 && path[path.len() - 1] == PATH_SEPARATOR {
        return Some(VfsError::EmptyComponent);
    }
    None
}

/// The reference component split.
// CEP:WHAT: Splits components on the separator and classifies each in order.
// CEP:WHY: The parser's component loop is the grammar's final stage; the oracle re-derives the split with an independent cursor walk.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over the non-empty input the caller validated.
// CEP:ASSUMES: Non-empty input.
// CEP:COST: O(path length).
// CEP:EVIDENCE: proof_path_parse_fail_closed.
fn reference_component_error(path: &[u8]) -> Option<VfsError> {
    let mut cursor = if path[0] == PATH_SEPARATOR { 1 } else { 0 };
    let mut count = 0;
    while cursor < path.len() {
        let end = match path[cursor..]
            .iter()
            .position(|byte| *byte == PATH_SEPARATOR)
        {
            Some(offset) => cursor + offset,
            None => path.len(),
        };
        let component = &path[cursor..end];
        if let Some(error) = reference_single_component(component, &mut count) {
            return Some(error);
        }
        cursor = end + 1;
    }
    None
}

/// The reference single-component classifier.
// CEP:WHAT: Classifies one component (empty, dropped marker, length, count).
// CEP:WHY: The per-component check order (empty, marker drop, name length, count bound) is the documented contract; the oracle mirrors it.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over every component.
// CEP:ASSUMES: The count tracks kept components including parents.
// CEP:COST: O(component length).
// CEP:EVIDENCE: proof_path_parse_fail_closed.
fn reference_single_component(component: &[u8], count: &mut usize) -> Option<VfsError> {
    if component.is_empty() {
        return Some(VfsError::EmptyComponent);
    }
    if component == CURRENT_DIR {
        return None;
    }
    if component != PARENT_DIR && component.len() > NAME_MAX {
        return Some(VfsError::ComponentTooLong);
    }
    *count += 1;
    if *count > MAX_COMPONENTS {
        return Some(VfsError::TooManyComponents);
    }
    None
}

/// Reports whether a byte is rejected by the grammar alphabet.
// CEP:WHAT: The oracle's byte predicate over the documented constants.
// CEP:WHY: Independent control flow over the same named constants keeps the alphabet check honest without calling the implementation's predicate.
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate.
// CEP:ASSUMES: NUL is included here and classified first by the caller.
// CEP:COST: O(1).
// CEP:EVIDENCE: proof_path_parse_fail_closed.
fn offending_byte(byte: u8) -> bool {
    byte == NUL_BYTE || byte <= CONTROL_LIMIT || byte == BACKSLASH_BYTE || byte == DEL_BYTE
}

/// The reference permission grant: the documented iff-condition.
// CEP:WHAT: Recomputes the grant decision from the bit layout constants.
// CEP:WHY: The deny-by-default property is an iff: granted exactly when the class triple holds the kind bit and the capability set holds the class bit; the oracle recomputes both from the named constants with independent control flow.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over the full raw input space.
// CEP:ASSUMES: The bit layout constants are the documented ones; bits above the modeled masks do not affect the shifts used here.
// CEP:COST: O(1); one shift-mask test on the mode word and one mask test on the capability byte.
// CEP:EVIDENCE: proof_permission_default_deny asserts equality with the gate over the full symbolic space.
pub(crate) fn reference_grant(
    raw_mode: u16,
    class: PrincipalClass,
    kind: AccessKind,
    raw_caps: u8,
) -> bool {
    let class_shift = match class {
        PrincipalClass::Owner => MODE_OWNER_SHIFT,
        PrincipalClass::Group => MODE_GROUP_SHIFT,
        PrincipalClass::Other => MODE_OTHER_SHIFT,
    };
    let kind_bit = match kind {
        AccessKind::Read => MODE_READ_BIT,
        AccessKind::Write => MODE_WRITE_BIT,
        AccessKind::Execute => MODE_EXEC_BIT,
    };
    let mode_grants = (raw_mode >> class_shift) & kind_bit != 0;
    let cap_bit = match kind {
        AccessKind::Read => CAP_FS_READ_BIT,
        AccessKind::Write => CAP_FS_WRITE_BIT,
        AccessKind::Execute => CAP_FS_EXEC_BIT,
    };
    let caps_grant = (raw_caps & cap_bit) != 0;
    mode_grants && caps_grant
}

/// The reference longest-prefix oracle for the fixed proof table.
// CEP:WHAT: Recomputes the winning mount and subpath offset for the fixed three-mount table.
// CEP:WHY: The longest-prefix property is exact only against an independent computation: relative paths match nothing, the alpha and beta prefixes win one-component matches, and the root wins everything else.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over every parse result the harness produces.
// CEP:ASSUMES: The proof table holds the root, alpha, and beta mounts with the shared identifier constants.
// CEP:COST: O(1); one component comparison.
// CEP:EVIDENCE: proof_mount_longest_prefix asserts exact equality.
pub(crate) fn reference_mount_lookup(path: &ParsedPath) -> Option<(u32, usize)> {
    if !path.is_absolute() {
        return None;
    }
    let alpha = path
        .component(0)
        .map_or(false, |component| component.bytes == ALPHA_PREFIX_NAME);
    if alpha {
        return Some((ALPHA_MOUNT_ID, PREFIX_COMPONENTS));
    }
    let beta = path
        .component(0)
        .map_or(false, |component| component.bytes == BETA_PREFIX_NAME);
    if beta {
        return Some((BETA_MOUNT_ID, PREFIX_COMPONENTS));
    }
    Some((ROOT_MOUNT_ID, 0))
}
