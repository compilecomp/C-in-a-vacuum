// CEP:FILE: source/kernel/civ-fs/src/lib.rs
// CEP:WHAT: Crate root for the CIV initial native filesystem model (design.md 6.3 initial filesystem implementation, 6.4 storage security): module wiring for the checksum, codec, superblock and geometry, allocation bitmap, inode and extents, one-block directories, write-ahead journal, filesystem facade, transaction staging plumbing, error taxonomy, and the Kani harnesses.
// CEP:WHY: Wires the whole CIVFS on-disk model behind one no_std surface with typed failures and per-structure validation, and records the integration boundaries (block-device persistence CEP-138, growth and scale bounds CEP-139, encryption at rest CEP-140, second compatibility filesystem CEP-141) at the crate boundary.
// CEP:CLASS: CEP-1
// CEP:STATUS: partial
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-139
// CEP:FAILURE: none; module wiring only, no runtime failure paths of its own.
// CEP:ASSUMES: One mounted CIVfs instance per backing store at a time, enforced by the borrow checker through the &mut [u8] backing; the caller supplies the backing bytes and every argument; the model holds no block device, no interrupt, and no timer (the persistence boundary is ticket CEP-138).
// CEP:COST: compile-time wiring only; no runtime instructions beyond the referenced modules.
// CEP:EVIDENCE: cargo test -p civ-fs; cargo kani -p civ-fs (central run; harnesses in src/proofs_*.rs); fragments/proofs.json registry entries.
// CEP:SECURITY: The subsystem is the kernel's filesystem model (design.md 6.3, 6.4; CIV-REQ-012 storage); every API treats the whole backing store and every argument as untrusted (threat model TM-1, TM-2) and fails closed.
//! CIV initial native filesystem (CIVFS) model (design.md 6.3, 6.4).
//!
//! A hardware-free model of the first native filesystem. It runs over a
//! caller-provided `u8` backing "disk" and is built from validating
//! modules: a checksummed superblock with the region geometry
//! (`superblock`), a block-allocation bitmap with exact free-count
//! accounting (`bitmap`), a fixed inode table with extent lists
//! (`inode`), one-block linear directories (`dir`), a write-ahead
//! journal whose recovery replays exactly the committed transactions
//! (`journal`), and the `fs` facade that formats, mounts, and runs the
//! transactional mutation core. The block device that persists the
//! backing and every real-device geometry adaptation are a documented
//! integration point, not code in this crate (ticket CEP-138).
//!
//! # On-disk layout and geometry
//!
//! Block zero holds the 28-byte superblock: magic `CIVF`, version one,
//! block size (a power of two between 64 and 512 bytes), block count,
//! inode count, journal start (fixed at block one) and journal length
//! in blocks, then a checksum over the covered 24 bytes. The journal
//! occupies the blocks right after the superblock; the single bitmap
//! block follows; then the fixed inode table (36-byte packed slots);
//! every block from `data_start` upward is file data. The bitmap covers
//! every block; metadata bits are held set, so allocation can never
//! hand out a metadata block. The model bounds are documented per
//! module and collected under ticket CEP-139 (grow and shrink, quotas,
//! multi-block directories, subdirectories and path resolution, journal
//! wraparound, shadow-paged mount transactionality).
//!
//! # Transaction semantics and crash recovery
//!
//! Every mutation is one journal transaction: a BEGIN record, WRITE
//! records carrying the full new content of every block the mutation
//! touches (data, bitmap, inode table, directory), and a COMMIT
//! marker. The mutation is applied in place only after the COMMIT
//! marker is durable (the metadata-ordering rule), so the crash point
//! of every mutation is exactly the COMMIT marker: a crash before it
//! leaves the backing untouched (the partial transaction is discarded
//! at recovery), a crash after it is repaired by replaying the exact
//! writes. Recovery is idempotent: replayed regions are reset and
//! content writes are content-stable, so a second recovery changes
//! nothing. The journal applies an eager checkpoint: one transaction
//! must fit the whole region, and the region is reclaimed after each
//! commit.
//!
//! # Validation and failure policy
//!
//! All on-disk bytes are untrusted device input (threat model TM-1: a
//! malicious storage device) and all arguments are untrusted caller
//! input (TM-2). Every structure is re-parsed and re-validated through
//! total, panic-free codecs before any field is trusted; mount
//! validates the superblock (magic, version, checksum, geometry
//! consistency, backing fit), the bitmap (tail bits clear, metadata
//! bits set, exact free count), every inode (mode, reserved bytes,
//! checksum, extents inside the data region, non-overlapping, size
//! within the extent capacity), the root-directory shape, the root
//! directory block (names, inode indices, duplicate-free active set),
//! and the journal (record checksums, kinds, sequences, op order, write
//! targets). Every failure is a typed `FsError`; rejections at the
//! mutation boundary are transactional (the backing stays
//! byte-identical). One documented exception: mount-time recovery
//! replays a structurally valid journal before the post-recovery
//! validation pass, so a forged journal payload can be observed only
//! after its replay; full mount transactionality is the shadow-paging
//! increment of ticket CEP-139.
//!
//! # Checksum limits (design 6.4)
//!
//! The checksum is a two-accumulator wrapping (Fletcher-style) fold:
//! it detects every single-byte change and random corruption with
//! collision probability about two to the minus 32, but it is not a
//! forgery-resistant authenticator. A deliberate adversary who can
//! rewrite the disk can recompute consistent checksums; within the
//! model the journal COMMIT marker is the integrity boundary for
//! crash consistency, and the cryptographic boundary (encryption at
//! rest, key lifecycle, secure deletion limits) is ticket CEP-140.
//! The proof obligations (five bounded Kani harnesses) are pinned in
//! `src/proofs_superblock.rs`, `src/proofs_journal.rs`,
//! `src/proofs_bitmap.rs`, `src/proofs_inode.rs`, and
//! `src/proofs_dir.rs`.
//!
//! # Known subset (design.md 0.3)
//!
//! Implemented design.md 6.3 surfaces: the on-disk format, superblock,
//! allocation bitmap, inode format, directory format, file extents,
//! checksums, journaling, transaction semantics, crash recovery,
//! metadata ordering, and free-space management. UNDEFINED at this
//! increment, declared here rather than silently assumed: the block
//! device and backing persistence (ticket CEP-138), quotas, snapshot
//! semantics, grow/shrink, multi-block directories, subdirectories and
//! path resolution, journal wraparound beyond the eager checkpoint,
//! and mount transactionality (ticket CEP-139), encryption at rest,
//! key lifecycle, and secure deletion (design 6.4; ticket CEP-140),
//! file and directory permissions and symlinks (single-level root
//! namespace; the model has no path traversal surface; ticket
//! CEP-139), and the second compatibility filesystem (design.md 6.3
//! last paragraph; ticket CEP-141).
//!
//! # Integration points
//!
//! Depends on: nothing at this increment. Declared future dependency:
//! the `civ-block` block layer (ticket CEP-138), which will supply the
//! persistent backing this model currently borrows from the caller.
//! Depended on by: the future VFS (design.md 6.2), which mounts CIVFS
//! through this facade and adds the namespace, path resolution, and
//! caching layers (ticket CEP-139 scope).
//!
//! # Concurrency
//!
//! A `CivFs` is single-owner and not Sync or Send beyond the backing
//! store's autotraits; each public method's effect is atomic with its
//! call (no intermediate observable states, failures mutate nothing
//! except the documented post-COMMIT apply error class).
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

pub mod bitmap;
pub mod checksum;
pub mod codec;
pub mod dir;
pub mod error;
pub mod fs;
pub mod inode;
pub mod journal;
pub mod superblock;
mod txn;

#[cfg(kani)]
mod proofs_bitmap;

#[cfg(kani)]
mod proofs_dir;

#[cfg(kani)]
mod proofs_inode;

#[cfg(kani)]
mod proofs_journal;

#[cfg(kani)]
mod proofs_superblock;

pub use bitmap::{BitmapState, BITMAP_BITS_PER_BYTE};
pub use checksum::{checksum_bytes, CHECKSUM_FOLD_MASK, CHECKSUM_PACK_SHIFT};
pub use error::FsError;
pub use fs::{format, mount, CivFs, FormatParams, ROOT_INODE_INDEX};
pub use inode::{
    Extent, Inode, EXTENTS_PER_INODE, INODE_DISK_SIZE, INODE_MODE_DIR, INODE_MODE_FILE,
    INODE_MODE_FREE,
};
pub use journal::{JournalCursor, JournalLayout, RecoveryReport, JOURNAL_HEADER_SIZE};
pub use superblock::{
    Geometry, CIVFS_MAGIC, CIVFS_VERSION, MAX_BLOCK_SIZE, MIN_BLOCK_SIZE, SUPERBLOCK_DISK_SIZE,
};
