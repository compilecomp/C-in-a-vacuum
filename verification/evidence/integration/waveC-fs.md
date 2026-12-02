# civ-fs integration notes (agent F5)

## Workspace member

Add `source/kernel/civ-fs` to the integration workspace members list
(the member entry already exists in this copy's root `Cargo.toml`; that
edit is discarded at integration per the conventions). No dependencies
beyond the workspace package-inheritance keys: the crate is
dependency-free, `no_std`, zero-allocation, and caller-backed.

## Cross-crate integration points declared but NOT wired

- CEP-138 (block-device integration, the future civ-block layer): the
  persistent backing this model currently borrows from the caller. The
  seam is the `&mut [u8]` backing parameter of `format`/`mount` and the
  whole `CivFs<'a>` borrow; every on-disk access goes through the
  validated codecs, so the block layer can replace the backing with
  block-served reads/writes without touching the semantics. Cited from
  `src/lib.rs` (file header, module docs, Known subset, Integration
  points), `src/superblock.rs`, and `Cargo.toml`.
- CEP-139 (growth, scale, and namespace bounds): grow/shrink, quotas,
  multi-block directories, subdirectories and path resolution, journal
  wraparound beyond the eager checkpoint, cross-generation sequence
  stability, and mount-transactional shadow paging. The declared
  surfaces: `CivFs::dir_lookup` is the single-level lookup the future
  VFS (design.md 6.2) replaces with path resolution; the mount
  post-recovery validation is where shadow paging attaches. Cited from
  `src/lib.rs`, `src/fs.rs`, `src/journal.rs`, `src/dir.rs`,
  `src/superblock.rs`, and `Cargo.toml`.
- CEP-140 (encryption at rest, key lifecycle, secure deletion): the
  checksum module documents itself as a corruption detector with a
  forgery residual; the cryptographic boundary wraps the block layer
  of CEP-138. Cited from `src/checksum.rs`, `src/inode.rs`,
  `src/journal.rs`, `src/superblock.rs`, `src/lib.rs`, and
  `Cargo.toml`.
- CEP-141 (second compatibility filesystem): a second codec family
  behind the same facade discipline; nothing in this crate blocks it.
  Cited from `src/lib.rs` and `Cargo.toml`.

## Deviations and gate notes

- Severity-2 magic-number findings over comment text and numeric
  literals in test constants are the recorded deviation 9 (not
  chased), per the conventions; the cep_lint exit code is 0 with only
  severity-2 findings remaining. Severity 0/1 findings: zero after
  registration and the fixes below.
- Gate fixes made by F5 (source/test edits, CEP discipline kept):
  - `src/error.rs`: the CS-d201 CEP block moved inside the
    `impl fmt::Display` block to sit adjacent to `fn fmt` (the
    FUNC-BLOCK adjacency rule); content unchanged.
  - `src/fs.rs` was 825 lexed lines, over the 800-line CEP-1 ATOMIC
    bound: the transaction envelope and staging plumbing
    (`journal_append_txn` CS-d235, `stage_block_write` CS-d236,
    `read_inode` CS-d234, `encode_inode_slot`, `copy_staged_words`,
    `StagedBlock`, `STAGED_BLOCK_SIZE`) moved to the new
    `src/txn.rs` module (domain-named, CEP-1, 209 lines) with
    `pub(crate)` visibility; fs.rs is 659 lines. No behavior change;
    every CEP:EVIDENCE citation updated.
  - `tests/fs_tests.rs` was 1640 lexed lines, over the 800-line CC
    bound: split into three domain files with zero
    scenario/assertion changes and per-file CEP:TEST-* headers:
    `tests/fs_tests.rs` (the forged superblock/inode/directory mount
    matrix, tests one to three), `tests/fs_txn_tests.rs` (crash
    consistency, transactional rejections, resource exhaustion, the
    bitmap module matrix, tests four/five/seven/eight/nine), and
    `tests/fs_journal_tests.rs` (the forged-journal structure matrix
    and the journal append rules, tests six and ten). Shared helpers
    are duplicated per file (each test file is its own crate; a flat
    shared helper file would be auto-discovered as an extra test
    target). `cargo test -p civ-fs` now reports three test binaries
    (3+5+2 = the same 10 scenarios).
  - `assert_alloc_distinct_and_conserved` had 13 statements (over the
    10-statement CEP:ID threshold): the exhaustion drain moved into
    the new `assert_alloc_exhausted_exact` helper; both bodies are
    now within the threshold, so no new ID was minted and the
    CS-d237..CS-d240 test-ID range stays exact.
- Kani-shim latent-defect check (the sibling agents' method): scratch
  /tmp crates providing `kani::any`/`kani::assume` plus no-op
  `#[kani::proof]`/`#[kani::unwind]` attribute macros, a temporary
  path dependency, and `RUSTFLAGS="--cfg kani" cargo build -p
  civ-fs`; shim and dependency removed afterwards (manifest verified
  byte-identical again). Findings:
  - THREE latent E0503 borrow errors in `src/proofs_bitmap.rs`
    (`bitmap::alloc(..., &mut state, state.cursor)` passes `state`
    mutably and reads `state.cursor` in one argument list; invisible
    to normal builds because the module is cfg(kani)-gated and would
    have broken the central cargo kani run). Fix: read the cursor
    into a `hint`/`final_hint` local before the call at all three
    sites.
  - ONE unused-import warning (`JOURNAL_FIXED_START` in
    `src/proofs_superblock.rs`); removed.
  - After the fixes: 0 errors (only the expected dead-code warnings
    from the stub macro not marking reachability; real Kani marks
    `#[kani::proof]` fns reachable). All gates re-run green on the
    final sources.
- Unwind bounds for the central kani run: CS-e26 = 64,
  CS-e27 = 352, CS-e28 = 32, CS-e29 = 48, CS-e30 = 32.
- Test matrix: 10 scenario fns across three test files
  (adversarial-dominant, every FsError arm constructed and asserted
  at least once across the matrix; the durable-write happy path is
  embedded in the committed-crash scenario). Host-side allocation
  (owned Vec backings) is test-only and marked in the test headers'
  CEP:ASSUMES; the code under test is allocation-free.

## Rosetta registration

- `docs/registry.json`: appended 45 entries (append-only; 367 -> 412)
  - function IDs CS-d201..CS-d236 (error display, checksum,
  superblock, bitmap, inode, directory, journal, facade, and
  transaction-plumbing functions), test-witness IDs
  CS-d237..CS-d240, and proof IDs CS-e26..CS-e30.
- `docs/functions/CS/<ID>.md`: forty-five files in the mandated
  Tier 1 / Tier 2 / Silent Failure Checklist format.
- Fragment registry: `fragments/rosetta.json` (45 entries),
  `fragments/proofs.json` (5 entries, result UNVERIFIED pending the
  central cargo kani run), `fragments/smt.json` (5 entries),
  `fragments/tickets.md` (CEP-138/139/140/141), this
  `fragments/integration.md`.
- Post-registration gates: `cargo run -p cep_lint -- source/kernel/civ-fs`
  exits 0 (zero severity 0/1 findings); `cargo run -p cep_lint --
  docs/functions` exits 0 (DOC-TIERS and DOC-INQUISITION satisfied by
  the generated tree; the DOC-FILE bijection is globally consistent).
