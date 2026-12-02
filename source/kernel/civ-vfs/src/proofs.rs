// CEP:FILE: source/kernel/civ-vfs/src/proofs.rs
// CEP:WHAT: The Kani bounded model-checking harnesses for the path grammar and the resolver (parse fail-closed exact classification against the reference oracle; resolver termination under symbolic cyclic links with the mount-root barrier), plus the shared harness bounds both proof modules consume.
// CEP:WHY: design.md 6.2, 6.4 and CIV-REQ-003 make the fail-closed grammar and the traversal barrier mechanical obligations (standards 54.1 FV prime law), discharged against the shipped source with an independently reimplemented oracle (proofs_reference.rs), not review comments; the sibling modules proofs_fd.rs, proofs_perm.rs, and proofs_mount.rs carry the remaining harnesses.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded models, declared per harness: path bytes up to PROOF_PATH_LEN with fully symbolic values; resolver links fully symbolic over a PROOF_NODES-node array with a fixed three-component path. Unwind bounds are declared on every harness.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-vfs --harness proof_path_parse_fail_closed; cargo kani -p civ-vfs --harness proof_resolver_cycle_terminates; per-harness logs land in verification/evidence/kani/ at the central run; status per verification/proof-registry.json.
// CEP:SECURITY: The harnesses model the threat-model adversaries directly: TM-2 arbitrary paths and node links.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-vfs --harness proof_<name>
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact shipped source (no abstract model). Bounded: path bytes, node array size, and component counts are bounded per the declared constants; the length-bound grammar arms (PathTooLong, ComponentTooLong, TooManyComponents) and deeper node arrays are pinned by the adversarial unit matrix in tests/vfs_tests.rs instead of symbolically. Unbounded universality is not claimed and is the declared FV-1 gap.
// CEP:FV-AXIOMS: none
//! Kani proof harnesses for the path grammar and the resolver.
//!
//! Every harness runs against the same source the kernel ships and
//! compares against the independent oracles in
//! `proofs_reference.rs`; bounds are declared per harness and
//! registered in verification/proof-registry.json.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::error::VfsError;
use crate::mount::{MountFlags, MountTable};
use crate::node::VfsNode;
use crate::path::{ParsedPath, PATH_SEPARATOR};
use crate::perm::ModeBits;
use crate::proofs_reference::reference_error;
use crate::resolve::{resolve, TRAIL_HOP_MAX};

/// The symbolic path length bound for the grammar harness.
// CEP:WHAT: The grammar harness path length bound constant.
// CEP:WHY: Declares the bounded symbolic byte space of the grammar harness; shared with the registry entry.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: A model bound; length-bound grammar arms are unit-pinned.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_path_parse_fail_closed.
pub(crate) const PROOF_PATH_LEN: usize = 8;

/// The node count of the resolver harness array.
// CEP:WHAT: The resolver and mount harness node count constant.
// CEP:WHY: The bounded store size both harnesses insert mounts against; one named constant keeps the two modules' stores consistent.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Mount root indices in both harnesses stay inside this bound.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_resolver_cycle_terminates; proof_mount_longest_prefix.
pub(crate) const PROOF_NODES: usize = 4;

/// The mount root node index of the resolver harness.
// CEP:WHAT: The resolver and mount harness root index constant.
// CEP:WHY: Both harnesses root their root mount at the same store slot; one named constant keeps the wiring consistent.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Inside the PROOF_NODES-sized store.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_resolver_cycle_terminates; proof_mount_longest_prefix.
pub(crate) const PROOF_ROOT_INDEX: u32 = 0;

/// The component count of the resolver harness path.
// CEP:WHAT: The resolver harness path component count constant.
// CEP:WHY: The exact-steps assertion needs the expected subpath component count as a named bound.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The harness path parses to exactly this many components.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_resolver_cycle_terminates.
pub(crate) const PROOF_RESOLVE_STEPS: usize = 3;

/// The name of the resolver harness root node.
// CEP:WHAT: The resolver harness root name constant.
// CEP:WHY: The harness store distinguishes the root node's name so child matching exercises the first-match rule.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Grammar-legal static name.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_resolver_cycle_terminates.
pub(crate) const PROOF_ROOT_NAME: &[u8] = b"z";

/// The name of the resolver harness child nodes.
// CEP:WHAT: The resolver harness child name constant.
// CEP:WHY: The harness path's name components match this name so the walk exercises symbolic child links.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Grammar-legal static name.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: proof_resolver_cycle_terminates.
pub(crate) const PROOF_LEAF_NAME: &[u8] = b"a";

/// Harness: the path grammar fails closed with exact classification.
///
/// Fully symbolic bytes up to the declared length and a symbolic
/// length: the parser's decision is exactly the independent reference's
/// decision (acceptance and the typed rejection arm both), the
/// component count stays in bounds, and the absolute flag is exactly
/// the leading-separator byte (no panic anywhere in the space).
// CEP:ID: CS-e21
// CEP:WHAT: Proves parse accepts exactly the documented grammar and classifies every rejection exactly, over bounded symbolic byte slices.
// CEP:WHY: Discharges the fail-closed grammar contract (design.md 6.4 path traversal prevention; CIV-REQ-003) over the untrusted-input boundary (TM-2) with an independent oracle, so accept/reject and the rejection arm are both pinned.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: up to PROOF_PATH_LEN fully symbolic bytes with a symbolic length at or below it; the length-bound arms are unit-pinned (FV-REFINEMENT).
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vfs --harness proof_path_parse_fail_closed; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(24)]
fn proof_path_parse_fail_closed() {
    let mut bytes = [0; PROOF_PATH_LEN];
    for slot in 0..PROOF_PATH_LEN {
        bytes[slot] = kani::any();
    }
    let length: u8 = kani::any();
    kani::assume(u32::from(length) <= PROOF_PATH_LEN as u32);
    let slice = &bytes[..usize::from(length)];
    match ParsedPath::parse(slice) {
        Ok(parsed) => {
            assert!(
                reference_error(slice).is_none(),
                "parser accepted input the grammar reference rejects"
            );
            assert!(
                parsed.component_count() <= crate::path::MAX_COMPONENTS,
                "component count above the model bound"
            );
            assert!(
                parsed.is_absolute() == (slice[0] == PATH_SEPARATOR),
                "absolute flag disagrees with the leading byte"
            );
        }
        Err(error) => {
            assert_eq!(
                reference_error(slice),
                Some(error),
                "parser classification disagrees with the grammar reference"
            );
        }
    }
}

/// Harness: resolution terminates with a typed outcome under symbolic
/// links that may cycle.
///
/// A small node array with fully symbolic parent and child links (any
/// u32, so forged out-of-bounds links are in the space) and a fixed
/// three-component path over the root mount: the resolver either
/// resolves exactly (node in bounds, step count exact, hop count within
/// the bound, and the parent chain re-walk lands on the mount root) or
/// returns one of the typed walk or trail errors; no panic and no
/// out-of-bounds array read anywhere in the space.
// CEP:ID: CS-e22
// CEP:WHAT: Proves resolver termination and typed classification over symbolic cyclic node links with the mount-root barrier.
// CEP:WHY: Discharges the bounded-termination and traversal-prevention contract (design.md 6.2 resolver, 6.4 mount isolation; CIV-REQ-003) against adversarial caller node data (TM-2): cycles, forged indices, and escape attempts all fail closed within the declared bounds.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bounds: PROOF_NODES nodes, one symbolic child link and one symbolic parent link per node, a fixed three-component absolute path, the root mount at node PROOF_ROOT_INDEX, and the shipped TRAIL_HOP_MAX budget; deeper arrays are unit-pinned.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vfs --harness proof_resolver_cycle_terminates; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(56)]
fn proof_resolver_cycle_terminates() {
    let mut nodes: [VfsNode; PROOF_NODES] = [
        VfsNode::directory(PROOF_LEAF_NAME, ModeBits::from_raw(0)).expect("static name"),
        VfsNode::directory(PROOF_LEAF_NAME, ModeBits::from_raw(0)).expect("static name"),
        VfsNode::directory(PROOF_LEAF_NAME, ModeBits::from_raw(0)).expect("static name"),
        VfsNode::directory(PROOF_LEAF_NAME, ModeBits::from_raw(0)).expect("static name"),
    ];
    for slot in 0..PROOF_NODES {
        let name: &[u8] = if slot == PROOF_ROOT_INDEX as usize {
            PROOF_ROOT_NAME
        } else {
            PROOF_LEAF_NAME
        };
        let parent: u32 = kani::any();
        let child: u32 = kani::any();
        nodes[slot] = VfsNode::directory(name, ModeBits::from_raw(0))
            .expect("static names are grammar-legal")
            .with_parent(parent)
            .with_children(&[child])
            .expect("one child fits the list bound");
    }
    let mut table = MountTable::new();
    let root_prefix = ParsedPath::parse(b"/").expect("the root path is grammar-legal");
    table
        .insert(
            &root_prefix,
            PROOF_ROOT_INDEX,
            PROOF_NODES,
            MountFlags::empty(),
        )
        .expect("the root mount is insertable");
    let path = ParsedPath::parse(b"/a/../a").expect("the harness path is grammar-legal");
    match resolve(&table, &nodes, &path) {
        Ok(trail) => {
            assert!(
                (trail.node() as usize) < PROOF_NODES,
                "resolved node outside the node array"
            );
            assert_eq!(
                trail.steps(),
                PROOF_RESOLVE_STEPS,
                "the walk must consume exactly the subpath components"
            );
            assert!(
                trail.hops() <= TRAIL_HOP_MAX,
                "validated hops above the hop budget"
            );
            let mut node = trail.node();
            for _ in 0..trail.hops() {
                node = nodes[node as usize].parent();
            }
            assert_eq!(
                node, PROOF_ROOT_INDEX,
                "the parent chain does not end at the mount root"
            );
        }
        Err(error) => {
            assert!(
                matches!(
                    error,
                    VfsError::NodeIndexInvalid
                        | VfsError::NoSuchEntry
                        | VfsError::MountEscape
                        | VfsError::CycleDetected
                        | VfsError::DepthExceeded
                ),
                "resolver returned an error outside the declared walk/trail set"
            );
        }
    }
}
