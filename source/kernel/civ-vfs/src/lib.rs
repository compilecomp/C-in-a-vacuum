// CEP:FILE: source/kernel/civ-vfs/src/lib.rs
// CEP:WHAT: Crate root for the CIV virtual-filesystem layer model (design.md 6.2 filesystem framework, 6.4 storage security, 9.1 capability integration): module wiring for the path grammar, the node store model, the mount table, the descriptor table, the permission gate, the resolver, the error taxonomy, and the Kani harnesses.
// CEP:WHY: Wires the kernel's path and file-handle authority behind one no_std surface so the syscall and file layers depend on a single proof-backed unit with typed failures, and records the inode-store, access-control, and credentials boundaries (tickets CEP-135, CEP-136, CEP-137) at the crate boundary.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: none; module wiring only, no runtime failure paths of its own.
// CEP:ASSUMES: The model runs over caller-provided stores (the flat node array) and caller-owned tables; this crate allocates nothing, holds no hardware, and defines no I/O; single-owner structures, not Sync or Send beyond their autotraits, until the design.md 3.5 synchronization increment defines the locking contract.
// CEP:COST: compile-time wiring only; no runtime instructions beyond the referenced modules.
// CEP:EVIDENCE: cargo test -p civ-vfs; cargo kani -p civ-vfs (per-harness logs land in verification/evidence/kani/ at the central run); entries in verification/proof-registry.json.
// CEP:SECURITY: This crate is the kernel's path and file-handle authority model (design.md 6.2, 6.4; CIV-REQ-003): paths, mount requests, node links, handles, and permission requests are untrusted (threat model TM-2) and descriptor handles are unforgeable-by-guessing generational tokens (TM-3); every API fails closed.
//! CIV virtual filesystem layer (design.md 6.2, 6.4, 9.1).
//!
//! A hardware-free, store-free model of the kernel's path and
//! file-handle authority. It has six parts: the lexical path grammar
//! (`path`), the caller-provided node store model (`node`), the mount
//! table with prefix isolation (`mount`), the generational
//! file-descriptor table (`fd`), the mode-bits-plus-capability
//! permission gate (`perm`), and the path resolver with the mount-root
//! barrier and cycle-safe trail validation (`resolve`). The actual
//! inode store is a caller-provided flat node array with parent and
//! child links: the VFS never allocates, and every link is validated
//! at use (the real store is the CEP-135 integration).
//!
//! # Path grammar and traversal prevention
//!
//! `ParsedPath::parse` accepts a byte slice under a documented
//! grammar: a single leading separator marks the root (absolute
//! paths), separators bound non-empty components, current-directory
//! components are dropped during normalization, and parent components
//! (`..`) are kept as semantic input for the resolver. NUL bytes,
//! control and escape-shaped bytes, trailing separators, over-length
//! paths and components, and over-count components fail closed with
//! typed errors, in a documented check order that the Kani harness
//! pins against an independent reference. Parent components are not
//! cancelled lexically: the resolver applies them against the node
//! tree behind the mount-root barrier, so a traversal chain like
//! `/a/b/../../..` or the lexical mount-prefix bypass `/mnt/../etc`
//! fails closed with `MountEscape` (the documented design choice: the
//! barrier errors rather than clamping).
//!
//! # Mount table and prefix isolation
//!
//! `MountTable::insert` validates that the prefix is absolute, that
//! the mount's root node exists in the caller's store, and that
//! non-root prefixes do not nest (equal, ancestor, or descendant); the
//! pure root mount is the namespace cover and coexists with every
//! non-root prefix. `lookup` returns the unique longest matching
//! prefix (uniqueness holds because any two prefixes of one path are
//! comparable and comparable non-root prefixes were rejected), plus
//! the offset where the subpath below the mount starts.
//!
//! # Descriptor generation and handle safety
//!
//! `FdHandle` packs a u32 slot index, a u16 generation, and a
//! must-be-zero tag field into one u64 (the civ-proc pattern). Every
//! vacancy of a slot advances that slot's generation, so a handle
//! minted before a close fails closed afterwards. Residual: the u16
//! generation wraps after 65536 closes of one slot, and within the
//! modeled space a caller that guesses the exact live (index,
//! generation, zero tag) value of an occupied slot is indistinguishable
//! from a holder (the encoding-level mitigation scope is recorded in
//! the threat model's TM-3 registry entry).
//!
//! # Resolver bounds and cycle safety
//!
//! `resolve` is O(components + `TRAIL_HOP_MAX`): the component walk
//! visits at most one node per component, and the post-walk trail
//! validation walks the parent chain from the result back to the mount
//! root with Floyd cycle detection bounded by the hop budget. A parent
//! chain whose tail-plus-period exceeds the hop bound is reported as
//! `DepthExceeded` rather than `CycleDetected` (both fail closed and
//! bound the work; the residual is recorded). The result carries the
//! full validation trail: mount, node, component steps, and validated
//! hops.
//!
//! # Permission gate
//!
//! `perm` is deny-by-default with two independent checks that must
//! both pass: the caller's principal class triple in the node's mode
//! bits must grant the access kind, and the presented capability set
//! must hold the class the operation kind requires. The requirement is
//! derived from the `AccessKind` enum, never presented by the caller.
//! The principal classification (owner/group/other from process
//! credentials) is the CEP-137 integration; the capability-class
//! mapping to `civ-capability` rights and the label integration with
//! the access-control engine are the CEP-136 integration.
//!
//! # Failure policy
//!
//! Every fallible operation returns a typed `VfsError`. Rejections are
//! transactional: the mount table and descriptor table are unchanged
//! after a rejected insert, open, lookup, or close. There are no
//! panic paths: every public function is total over its input space
//! (the Kani harnesses check this over full symbolic ranges for the
//! handle, mode, and path-classification inputs).
//!
//! # Known subset (design.md 0.3)
//!
//! Implemented design.md 6.2/6.4/9.1 surfaces: the path grammar and
//! normalization, the mount manager with prefix isolation and flags,
//! the namespace longest-prefix lookup, the path resolver over a
//! caller node store, the descriptor table with generations, and the
//! mode-plus-capability permission gate. UNDEFINED at this increment,
//! declared here rather than silently assumed: the real inode store
//! and directory mutation (create, link, unlink, rename: CEP-135),
//! security labels and the LSM policy hook (civ-ac: CEP-136), the
//! principal and group identity source (civ-proc credentials:
//! CEP-137), file locking, the directory and inode caches, metadata
//! caching and writeback, symlinks, and the mount-point remounting of
//! parent traversal (`..` at a mount root fails closed by design).
//!
//! # Integration points
//!
//! Depends on: nothing at this increment. Declared future
//! dependencies: the civ-fs inode store (CEP-135) supplying the node
//! array, the civ-ac access-control engine (CEP-136) consuming the
//! gate decisions and supplying labels, and civ-proc credentials
//! (CEP-137) classifying principals. Depended on by: the syscall file
//! layer (open/read/write/close paths) through this crate's parse,
//! lookup, resolve, gate, and descriptor surfaces.
//!
//! # Concurrency
//!
//! All structures are single-owner and not Sync or Send beyond their
//! autotraits; cross-CPU VFS access requires the design.md 3.5
//! synchronization increment to define the locking and memory-ordering
//! contract. Each public method's effect is atomic with its call: no
//! intermediate observable states, and failures mutate nothing.
#![no_std]
#![deny(unsafe_code)]
#![deny(missing_docs)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod error;
pub mod fd;
pub mod mount;
pub mod node;
pub mod path;
pub mod perm;
pub mod resolve;

#[cfg(kani)]
mod proofs;

#[cfg(kani)]
mod proofs_fd;

#[cfg(kani)]
mod proofs_mount;

#[cfg(kani)]
mod proofs_perm;

#[cfg(kani)]
mod proofs_reference;

pub use error::VfsError;
pub use fd::{FdEntry, FdHandle, FdState, FdTable, OpenMode, FD_TABLE_MAX};
pub use mount::{Mount, MountFlags, MountId, MountTable, MAX_MOUNTS};
pub use node::{NodeKind, VfsNode, MAX_CHILDREN, PARENT_NONE};
pub use path::{
    ComponentKind, ParsedPath, PathComponent, MAX_COMPONENTS, MAX_PATH_BYTES, NAME_MAX,
};
pub use perm::{
    AccessKind, CapabilityClass, CapabilitySet, ModeBits, PrincipalClass, CAP_FS_EXEC_BIT,
    CAP_FS_READ_BIT, CAP_FS_WRITE_BIT, MODE_EXEC_BIT, MODE_GROUP_SHIFT, MODE_OTHER_SHIFT,
    MODE_OWNER_SHIFT, MODE_PERMISSION_MASK, MODE_READ_BIT, MODE_WRITE_BIT,
};
pub use resolve::{ResolveTrail, TRAIL_HOP_MAX};
