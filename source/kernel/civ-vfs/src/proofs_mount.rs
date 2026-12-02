// CEP:FILE: source/kernel/civ-vfs/src/proofs_mount.rs
// CEP:WHAT: The Kani bounded model-checking harness for the mount table: longest-prefix lookup exactness (winning identifier, subpath offset, subpath count, and prefix agreement) against the independent reference oracle over bounded symbolic paths of a four-symbol alphabet.
// CEP:WHY: design.md 6.2 names the mount manager and namespace manager as VFS framework components and CIV-REQ-003 makes the deterministic path-to-mount mapping a mechanical obligation (standards 54.1 FV prime law); the harness discharges it against the shipped lookup over the bounded symbolic path space with an independently reimplemented oracle.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. The harness is excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Declared model bounds: the fixed three-mount table with the shared identifier constants, path bytes over the four-symbol alphabet up to PROOF_MOUNT_PATH_LEN with a symbolic length, and mount root indices inside the shared PROOF_NODES-sized store.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-vfs --harness proof_mount_longest_prefix; the log lands in verification/evidence/kani/ at the central run; status per verification/proof-registry.json.
// CEP:SECURITY: The harness models the threat-model adversary directly: TM-2 arbitrary paths over the bounded alphabet.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-vfs --harness proof_mount_longest_prefix
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: The harness exercises the exact shipped source (no abstract model) over the bounded four-symbol alphabet and path length; the insertion-validation arms (NotAbsolute, MountRootMissing, MountNested, MountTableFull) and paths beyond the alphabet are pinned by the adversarial unit matrix in tests/vfs_table_tests.rs instead of symbolically. Unbounded universality is not claimed and is the declared FV-1 gap.
// CEP:FV-AXIOMS: none
//! Kani proof harness for the mount table.
//!
//! The harness runs against the same source the kernel ships and
//! compares against the independent oracle in `proofs_reference.rs`;
//! bounds are declared per harness and registered in
//! verification/proof-registry.json.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::error::VfsError;
use crate::mount::{MountFlags, MountTable};
use crate::path::{ParsedPath, PATH_SEPARATOR};
use crate::proofs::{PROOF_NODES, PROOF_ROOT_INDEX};
use crate::proofs_reference::reference_mount_lookup;

/// The symbolic path length bound for the mount harness.
// CEP:WHAT: The mount harness path length bound constant.
// CEP:WHY: Declares the bounded symbolic byte space of the mount harness; shared with the registry entry.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: A model bound; longer paths are unit-pinned.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_mount_longest_prefix.
pub(crate) const PROOF_MOUNT_PATH_LEN: usize = 6;

/// The alphabet size of the mount harness path bytes.
// CEP:WHAT: The mount harness alphabet constant.
// CEP:WHY: The bounded alphabet keeps the symbolic path space tractable while exercising the separator and three name letters.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Grammar-relevant bytes only (the separator and three name letters).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_mount_longest_prefix.
pub(crate) const PROOF_MOUNT_ALPHABET: [u8; 4] = [PATH_SEPARATOR, b'a', b'b', b'c'];

/// The last legal alphabet selector value.
// CEP:WHAT: The mount harness alphabet selector ceiling constant.
// CEP:WHY: The symbolic selector is masked to the alphabet's index range; the ceiling is the named bound.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Values above the ceiling are unreachable after the assume.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_mount_longest_prefix.
pub(crate) const PROOF_MOUNT_ALPHABET_LAST: u8 = 3;

/// The alpha mount prefix with its leading separator.
// CEP:WHAT: The alpha prefix byte constant.
// CEP:WHY: The harness table builds the /a prefix from a fixed byte string next to the shared name constant.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Parses to one absolute component named ALPHA_PREFIX_NAME.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_mount_longest_prefix.
pub(crate) const ALPHA_PREFIX_NAME_WITH_SLASH: &[u8] = b"/a";

/// The beta mount prefix with its leading separator.
// CEP:WHAT: The beta prefix byte constant.
// CEP:WHY: The harness table builds the /b prefix from a fixed byte string next to the shared name constant.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Parses to one absolute component named BETA_PREFIX_NAME.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_mount_longest_prefix.
pub(crate) const BETA_PREFIX_NAME_WITH_SLASH: &[u8] = b"/b";

/// The alpha mount's root node index.
// CEP:WHAT: The alpha root node index constant.
// CEP:WHY: The harness table's alpha mount roots at a distinct in-bounds node.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Inside the PROOF_NODES-sized store.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_mount_longest_prefix.
pub(crate) const ALPHA_ROOT_INDEX: u32 = 1;

/// The beta mount's root node index.
// CEP:WHAT: The beta root node index constant.
// CEP:WHY: The harness table's beta mount roots at a distinct in-bounds node.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Inside the PROOF_NODES-sized store.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_mount_longest_prefix.
pub(crate) const BETA_ROOT_INDEX: u32 = 2;

/// Harness: mount lookup returns exactly the longest matching prefix.
///
/// A fixed three-mount table (root, alpha, beta, inserted in identifier
/// order) and a symbolic path over a four-symbol alphabet up to the
/// declared length: the lookup's winning identifier and subpath offset
/// are exactly the independent reference's, the winning prefix matches
/// the path component-for-component up to the offset, and relative
/// paths fail closed as NotAbsolute (the reference matches nothing);
/// parse failures inside the bounded alphabet are exactly the
/// empty-component arm.
// CEP:ID: CS-e25
// CEP:WHAT: Proves lookup selects exactly the longest matching prefix with the exact subpath offset over bounded symbolic paths.
// CEP:WHY: Discharges the deterministic namespace mapping contract (design.md 6.2 mount manager and namespace manager; CIV-REQ-003): the longest-prefix rule is exact against an independent oracle, so path-to-mount ambiguity is impossible.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bounds: the fixed three-mount table with the shared identifier constants, path bytes over the four-symbol alphabet up to PROOF_MOUNT_PATH_LEN with a symbolic length, and mount root indices inside a PROOF_NODES-sized store.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vfs --harness proof_mount_longest_prefix; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(30)]
fn proof_mount_longest_prefix() {
    let mut table = MountTable::new();
    let root_prefix = ParsedPath::parse(b"/").expect("the root prefix is grammar-legal");
    let alpha_prefix =
        ParsedPath::parse(ALPHA_PREFIX_NAME_WITH_SLASH).expect("the alpha prefix is grammar-legal");
    let beta_prefix =
        ParsedPath::parse(BETA_PREFIX_NAME_WITH_SLASH).expect("the beta prefix is grammar-legal");
    table
        .insert(
            &root_prefix,
            PROOF_ROOT_INDEX,
            PROOF_NODES,
            MountFlags::empty(),
        )
        .expect("the root mount is insertable");
    table
        .insert(
            &alpha_prefix,
            ALPHA_ROOT_INDEX,
            PROOF_NODES,
            MountFlags::read_only(),
        )
        .expect("the alpha mount is insertable");
    table
        .insert(
            &beta_prefix,
            BETA_ROOT_INDEX,
            PROOF_NODES,
            MountFlags::empty(),
        )
        .expect("the beta mount is insertable");
    let mut bytes = [0; PROOF_MOUNT_PATH_LEN];
    for slot in 0..PROOF_MOUNT_PATH_LEN {
        let selector: u8 = kani::any();
        kani::assume(selector <= PROOF_MOUNT_ALPHABET_LAST);
        bytes[slot] = PROOF_MOUNT_ALPHABET[usize::from(selector)];
    }
    let length: u8 = kani::any();
    kani::assume(length >= 1 && length <= PROOF_MOUNT_PATH_LEN as u8);
    if let Ok(path) = ParsedPath::parse(&bytes[..usize::from(length)]) {
        let expected = reference_mount_lookup(&path);
        match table.lookup(&path) {
            Ok(found) => {
                let (want_id, want_offset) =
                    expected.expect("an absolute path must have a reference mount");
                assert_eq!(
                    found.mount.id().as_u32(),
                    want_id,
                    "lookup did not select the reference mount"
                );
                assert_eq!(
                    found.sub_offset, want_offset,
                    "lookup subpath offset disagrees with the reference"
                );
                assert_eq!(
                    found.sub_count,
                    path.component_count() - want_offset,
                    "subpath count disagrees with the offset"
                );
                for index in 0..want_offset {
                    assert_eq!(
                        path.component(index),
                        found.mount.prefix().component(index),
                        "winning prefix does not match the path below it"
                    );
                }
            }
            Err(error) => {
                assert!(
                    expected.is_none() && error == VfsError::NotAbsolute,
                    "an absolute path failed lookup or a relative path matched"
                );
            }
        }
    } else {
        let error = ParsedPath::parse(&bytes[..usize::from(length)]).unwrap_err();
        assert_eq!(
            error,
            VfsError::EmptyComponent,
            "the bounded alphabet admits only empty-component parse failures"
        );
    }
}
