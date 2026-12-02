// CEP:FILE: source/kernel/civ-vfs/src/resolve.rs
// CEP:WHAT: The path resolver over the caller node array: mount lookup, the component walk (name matching against validated child links, parent steps behind the mount-root barrier), the intermediate-directory check, and the cycle-safe parent-trail validation (bounded hops with tortoise-hare cycle detection) that proves the result stays inside the mount's subtree.
// CEP:WHY: design.md 6.2 names the path resolver as the VFS framework's walk authority and 6.4 requires path traversal prevention and mount isolation: every child and parent link is arbitrary caller data (threat model TM-2) validated against the array bounds at each dereference, the '..' barrier at the mount root fails closed instead of escaping (the documented design choice: the barrier errors rather than clamping), and the post-walk trail validation bounds the work at components plus the hop bound even when the caller data contains parent cycles.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: resolve returns the typed errors of both layers (lookup's NotAbsolute and NoSuchMount; the walk's NodeIndexInvalid, MountEscape, NoSuchEntry, and NotADirectory; the trail's NodeIndexInvalid, MountEscape, CycleDetected, and DepthExceeded); no panic and no out-of-bounds array read on any caller node data.
// CEP:ASSUMES: The node array is the caller's authority at call time; the mount root index is re-validated against it; the walk visits at most one node per path component and the trail walk at most TRAIL_HOP_MAX hops; a parent chain whose tail-plus-period exceeds TRAIL_HOP_MAX is indistinguishable from a deep acyclic chain within the bound and reports DepthExceeded (recorded residual; both outcomes fail closed and bound the work).
// CEP:COST: resolve is O(components + TRAIL_HOP_MAX) with O(children) per name step: bounded work per the design; find_child validates every child link of the walked node (first name match wins, deterministic in slot order); validate_trail advances one tortoise hop and at most two hare hops per round.
// CEP:EVIDENCE: Kani harness proof_resolver_cycle_terminates (symbolic parent and child links over a small node array: exact resolution or a typed error, never a panic or out-of-bounds read); the traversal-attack and forged-index matrices in tests/vfs_tests.rs.
// CEP:SECURITY: This is the traversal-attack boundary (TM-2): '..' chains stop at the mount root (MountEscape), a lexical mount-prefix bypass like /mnt/../etc selects the deeper mount and then hits the same barrier, forged child and parent indices are rejected before dereference, and the trail validation refuses results whose parent chain leaves the mount subtree (design.md 6.4 mount isolation).

//! The path resolver over the caller node store.

use crate::error::VfsError;
use crate::mount::{MountId, MountTable};
use crate::node::{NodeKind, VfsNode, PARENT_NONE};
use crate::path::{ComponentKind, ParsedPath};

/// The maximum parent hops the trail validation walks.
// CEP:WHAT: The trail hop bound constant.
// CEP:WHY: The trail walk is the only unbounded-by-construction loop in the resolver (parent chains are arbitrary caller data); the bound is what makes resolution O(components + bound) and the DepthExceeded arm nameable.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: A model bound; chains deeper than the bound fail closed with DepthExceeded.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: the DepthExceeded arm in test_resolver_rejects_forged_indices_and_cycles; proof_resolver_cycle_terminates.
pub const TRAIL_HOP_MAX: usize = 24;

/// The resolution result: the node plus the validation trail.
// CEP:WHAT: The resolution result structure.
// CEP:WHY: design.md 6.2's path resolver returns the resolved object with its validation evidence: the winning mount, the node index, the component steps consumed below the mount, and the parent hops validated back to the mount root.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type produced only by a successful resolve.
// CEP:ASSUMES: node is in bounds and its parent chain reaches the mount root within hops (validated by the producing call).
// CEP:COST: O(1); Copy type.
// CEP:EVIDENCE: trail assertions in the resolver tests and proof_resolver_cycle_terminates.
// CEP:SECURITY: The trail fields are the audit evidence that the result is inside the mount (design.md 6.4).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ResolveTrail {
    mount: MountId,
    node: u32,
    steps: usize,
    hops: usize,
}

impl ResolveTrail {
    /// The winning mount's identifier.
    // CEP:WHAT: Returns the winning mount identifier.
    // CEP:WHY: Consumers audit which mount served the resolution.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: mount assertions in the resolver tests.
    #[inline]
    pub const fn mount(&self) -> MountId {
        self.mount
    }

    /// The resolved node index.
    // CEP:WHAT: Returns the resolved node index.
    // CEP:WHY: The index is the resolution result; the trail proves it is inside the mount.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Validated in bounds by the producing resolve call.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: node assertions across the resolver tests.
    #[inline]
    pub const fn node(&self) -> u32 {
        self.node
    }

    /// The component steps consumed below the mount prefix.
    // CEP:WHAT: Returns the walk step count.
    // CEP:WHY: The trail's walk half: exactly the subpath component count on success.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: step-count assertions in the resolver proof.
    #[inline]
    pub const fn steps(&self) -> usize {
        self.steps
    }

    /// The parent hops validated back to the mount root.
    // CEP:WHAT: Returns the trail hop count.
    // CEP:WHY: The trail's validation half: the chain length from the result to the mount root.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: At most TRAIL_HOP_MAX by construction.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: hop-bound assertions in the resolver proof.
    #[inline]
    pub const fn hops(&self) -> usize {
        self.hops
    }
}

/// Resolves an absolute path to a node inside the covering mount.
///
/// The walk consumes the subpath components below the winning mount
/// prefix: name components match children of the current node (every
/// child link of the walked node is validated in bounds before any
/// dereference, and the first name match in slot order wins), and
/// parent components follow the parent link unless the current node is
/// the mount root (the barrier: fail closed with
/// [`VfsError::MountEscape`]) or the link is missing or out of bounds.
/// Intermediate components must resolve to directories. After the walk,
/// the trail validation walks the parent chain from the result back to
/// the mount root within `TRAIL_HOP_MAX` hops, detecting cycles, so the
/// result is proven to stay inside the mount's subtree.
// CEP:ID: CS-d165
// CEP:WHAT: Walks the mount-prefixed subpath over the caller node array and validates the result's parent trail.
// CEP:WHY: design.md 6.2's path resolver and 6.4's traversal prevention: the walk is the authority that turns an untrusted path plus untrusted node links into either a validated node index or a typed rejection, with bounded work (components plus the hop bound) even on cyclic caller data (TM-2).
// CEP:STATUS: complete
// CEP:FAILURE: Returns the typed arms listed in the file header; never panics; every array dereference follows an in-bounds validation on the same index.
// CEP:ASSUMES: The mount table and node array are the caller's current state; lookup's sub_offset is within the path's component count (the prefix-matching contract); the component accessor's None arm is unreachable and fails closed as NodeIndexInvalid to keep the function total.
// CEP:COST: O(components + TRAIL_HOP_MAX) with O(children) per name step; deterministic: child matches resolve to the first matching slot.
// CEP:EVIDENCE: Kani harness proof_resolver_cycle_terminates; the traversal-attack, forged-index, and isolation matrices in tests/vfs_tests.rs.
// CEP:SECURITY: The barrier plus trail validation are the mount-isolation core (design.md 6.4): lexical prefix bypass attempts select the deeper mount and hit the barrier, and out-of-subtree results are rejected by the trail.
pub fn resolve(
    table: &MountTable,
    nodes: &[VfsNode],
    path: &ParsedPath,
) -> Result<ResolveTrail, VfsError> {
    let found = table.lookup(path)?;
    let root = found.mount.root();
    if root as usize >= nodes.len() {
        return Err(VfsError::NodeIndexInvalid);
    }
    let mut current = root;
    let count = path.component_count();
    for index in found.sub_offset..count {
        if let Some(component) = path.component(index) {
            current = match component.kind {
                ComponentKind::Parent => step_parent(nodes, current, root)?,
                ComponentKind::Name => {
                    let child = find_child(nodes, current, component.bytes)?;
                    if index + 1 < count && nodes[child as usize].kind() != NodeKind::Directory {
                        return Err(VfsError::NotADirectory);
                    }
                    child
                }
            };
        } else {
            return Err(VfsError::NodeIndexInvalid);
        }
    }
    let hops = validate_trail(nodes, current, root)?;
    Ok(ResolveTrail {
        mount: found.mount.id(),
        node: current,
        steps: count - found.sub_offset,
        hops,
    })
}

/// One parent step behind the mount-root barrier.
// CEP:WHAT: Applies one parent component with the barrier and link validation.
// CEP:WHY: design.md 6.4 path traversal prevention: the barrier decision (fail closed at the mount root) and the link validation live in one place so the barrier cannot be bypassed per step.
// CEP:STATUS: complete
// CEP:FAILURE: Returns MountEscape at the barrier or on a missing link, NodeIndexInvalid on an out-of-bounds link; never panics.
// CEP:ASSUMES: current is a validated in-bounds index (the walk's invariant).
// CEP:COST: O(1); one comparison and one link read with validation.
// CEP:EVIDENCE: the traversal-attack matrix in tests/vfs_tests.rs.
// CEP:SECURITY: The barrier is the fail-closed design choice: '..' at the mount root errors instead of clamping (TM-2, design.md 6.4).
fn step_parent(nodes: &[VfsNode], current: u32, root: u32) -> Result<u32, VfsError> {
    if current == root {
        return Err(VfsError::MountEscape);
    }
    let parent = nodes[current as usize].parent();
    if parent == PARENT_NONE {
        return Err(VfsError::MountEscape);
    }
    if parent as usize >= nodes.len() {
        return Err(VfsError::NodeIndexInvalid);
    }
    Ok(parent)
}

/// Finds the first child matching a name component.
// CEP:WHAT: Scans the walked node's child links, validating each in bounds, and matches the first name.
// CEP:WHY: design.md 6.2's resolver matches components against directory entries; validating every examined link before dereference is the forged-index defense (TM-2), and first-match slot order is the deterministic contract.
// CEP:STATUS: complete
// CEP:FAILURE: Returns NodeIndexInvalid on any out-of-bounds child link of the walked node, NoSuchEntry when no child matches; never panics.
// CEP:ASSUMES: current is a validated in-bounds index; the node's child count fits the fixed list by construction.
// CEP:COST: O(children) with one bounds check and one name comparison per link.
// CEP:EVIDENCE: the forged-child arm in test_resolver_rejects_forged_indices_and_cycles; the resolver proof over symbolic children.
// CEP:SECURITY: Unvalidated indices are never dereferenced; a forged link anywhere in the walked node's list fails the resolve (TM-2).
fn find_child(nodes: &[VfsNode], current: u32, name: &[u8]) -> Result<u32, VfsError> {
    let node = &nodes[current as usize];
    let mut found: Option<u32> = None;
    for slot in 0..node.child_count() {
        let child = match node.child(slot) {
            Some(child) => child,
            None => return Err(VfsError::NodeIndexInvalid),
        };
        if child as usize >= nodes.len() {
            return Err(VfsError::NodeIndexInvalid);
        }
        if found.is_none() && nodes[child as usize].name() == name {
            found = Some(child);
        }
    }
    match found {
        Some(child) => Ok(child),
        None => Err(VfsError::NoSuchEntry),
    }
}

/// Validates the parent trail from the result back to the mount root.
///
/// The walk is Floyd's cycle detection over the parent function: the
/// tortoise advances one hop per round (it is the validated walk), the
/// hare advances two while its links are valid and freezes when the
/// chain ahead of it breaks (a frozen hare proves the chain terminates,
/// so no cycle is missed). Meeting positions with valid links are
/// exactly the periodic case, so `CycleDetected` is exact within the
/// hop bound; a chain whose tail-plus-period exceeds the bound reports
/// `DepthExceeded` (the recorded residual: both outcomes fail closed
/// and bound the work). A chain that reaches no parent before the
/// mount root escapes the mount and reports `MountEscape`.
// CEP:ID: CS-d166
// CEP:WHAT: Walks the parent chain to the mount root with bounded hops and tortoise-hare cycle detection.
// CEP:WHY: design.md 6.4 mount isolation plus 6.2's resolver contract: the result must be proven inside the mount's subtree, the caller's parent links are arbitrary data that may cycle (TM-2), and the validation must terminate in bounded work regardless.
// CEP:STATUS: complete
// CEP:FAILURE: Returns NodeIndexInvalid on out-of-bounds links, MountEscape on a missing link or a chain that leaves the mount, CycleDetected on a detected parent cycle, DepthExceeded on chains longer than the hop bound; never panics.
// CEP:ASSUMES: start and root are validated in-bounds indices; the parent function is single-valued per node (one stored link).
// CEP:COST: O(TRAIL_HOP_MAX) rounds with at most three link reads per round; O(1) memory.
// CEP:EVIDENCE: Kani harness proof_resolver_cycle_terminates; the cycle and depth arms in test_resolver_rejects_forged_indices_and_cycles.
// CEP:SECURITY: Cycle-safety is the termination guarantee under adversarial caller data (TM-2); the trail is the isolation proof for the resolved node (design.md 6.4).
fn validate_trail(nodes: &[VfsNode], start: u32, root: u32) -> Result<usize, VfsError> {
    let mut tortoise = start;
    let mut hare = start;
    let mut hare_frozen = false;
    let mut hops = 0;
    while tortoise != root {
        if hops == TRAIL_HOP_MAX {
            if !hare_frozen && tortoise == hare {
                return Err(VfsError::CycleDetected);
            }
            return Err(VfsError::DepthExceeded);
        }
        let parent = nodes[tortoise as usize].parent();
        if parent == PARENT_NONE {
            return Err(VfsError::MountEscape);
        }
        if parent as usize >= nodes.len() {
            return Err(VfsError::NodeIndexInvalid);
        }
        tortoise = parent;
        hops += 1;
        if !hare_frozen {
            let first = nodes[hare as usize].parent();
            if first == PARENT_NONE || first as usize >= nodes.len() {
                hare_frozen = true;
            } else {
                let second = nodes[first as usize].parent();
                if second == PARENT_NONE || second as usize >= nodes.len() {
                    hare = first;
                    hare_frozen = true;
                } else {
                    hare = second;
                }
            }
        }
        if !hare_frozen && tortoise == hare {
            return Err(VfsError::CycleDetected);
        }
    }
    Ok(hops)
}
