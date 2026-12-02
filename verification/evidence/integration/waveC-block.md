# civ-block integration notes (agent F2)

## Workspace member

Add `source/kernel/civ-block` to the integration workspace members list (the
member entry already exists in this copy's root `Cargo.toml`; that edit is
discarded at integration per the conventions). No dependencies beyond the
workspace package-inheritance keys: the crate is dependency-free and `no_std`.

## Cross-crate integration points declared but NOT wired

- CEP-132 (NVMe driver port): drives `pop_front`, rings the doorbells, and
  injects `complete`. Cited from `src/lib.rs`, `src/queue.rs` (pop_front and
  scan_timeouts), and `Cargo.toml`.
- CEP-133 (DMA mapping integration to vmm/IOMMU): defines what the opaque
  buffer identifier (and its merge class byte) resolves to, plus the
  scatter-gather lists behind merged transfers. Cited from `src/lib.rs`,
  `src/request.rs`, `src/scheduler.rs`, and `Cargo.toml`.
- CEP-134 (deadline source: civ-time clock and scheduler tick): supplies
  every `now` reading for the timeout paths. Cited from `src/lib.rs`,
  `src/request.rs`, `src/queue.rs`, `src/flush.rs`, and `Cargo.toml`.
- Downstream (declared in `src/lib.rs` Integration points, not wired): the
  filesystem framework (design.md 6.2 writeback) submits requests and drains
  completions; storage-security services above the block boundary (design.md
  6.4 encryption at rest, key lifecycle, crash consistency) build on the
  untrusted-completion boundary this crate provides; design.md 3.5
  multi-queue/per-CPU synchronization is a declared future increment.

## Deviations and gate notes

- Severity-2 magic-number findings over comment text are the recorded
  deviation 9 (not chased), per the conventions; the lint exit code is 0
  with only severity-2 findings remaining.
- File splits performed to satisfy the cep_lint ATOMIC-FILE bounds, with
  zero semantic changes: `src/proofs.rs` was split into `src/proofs.rs`
  (shared snapshot, symbolic request generator, and the FIFO conservation
  harness) plus `src/proofs_completion.rs`, `src/proofs_merge.rs`,
  `src/proofs_flush.rs`, and `src/proofs_timeout.rs` (each `#[cfg(kani)]`,
  wired in `lib.rs`); and the merged scheduler submission path
  (`merge_decision`, `submit`, `apply_merge`) moved from `src/queue.rs`
  (892 lines) into the new domain file `src/scheduler.rs` as a second
  `impl BlockQueue` block, bringing `queue.rs` under the 800-line CEP-1
  bound. All CEP:IDs, method names, signatures, and bodies are unchanged;
  only the two file headers and `lib.rs` module wiring changed.
- CEP:IDs minted for the nine functions the DOC-ID rule flagged as
  over-threshold without identifiers (all inside this crate's allocated
  CS-d121..CS-d160 range): CS-d133 for the proof-support `snapshot`
  function and CS-d134..CS-d141 for the eight over-threshold test
  functions; each carries a rosetta entry, a registry row, and a doc file.
  The remaining two test functions stay under the statement threshold and
  correctly carry no ID.
- Rosetta registration: the crate's CEP:IDs (CS-d121..CS-d141,
  CS-e16..CS-e20) were appended to `docs/registry.json` and their
  `docs/functions/CS/<ID>.md` files generated from the
  `fragments/rosetta.json` content (the agent-acpi finishing-agent
  pattern), so the CEP-LINT-DOC-FILE gate passes; existing registry
  entries are untouched and the registry/doc-tree pair stays in exact
  agreement.
- Kani status: all five harnesses are registered UNVERIFIED; the central
  `cargo kani` run at integration is the pending verification step, with
  per-harness logs expected under `verification/evidence/kani/`. All five
  harness files plus the split scheduler path were compile-checked with a
  scratch kani-intrinsic shim (`RUSTFLAGS --cfg kani` against a `kani::any`
  stand-in) because kani itself cannot run in this environment; the
  central run is the authoritative verification.
- The `impl core::error::Error for BlockError {}` empty impl triggers the
  severity-2 EMPTY-BRANCH pattern finding (exit-irrelevant, recorded
  deviation class shared with civ-time's identical idiom).
- Recorded model residuals (documented in the crate docs, not silently
  assumed): a u16 slot generation aliases after 65536 drains of one slot,
  and the u64 submission sequence wraps after 2^64 enqueues of one queue
  instance (the flush barrier's ordering witness).
