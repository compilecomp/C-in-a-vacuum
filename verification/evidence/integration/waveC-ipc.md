# civ-ipc integration notes (agent W3-9)

## Workspace member

Add `source/kernel/civ-ipc` to the integration workspace members list
(the member entry already exists in this copy's root `Cargo.toml`; that
edit is discarded at integration per the conventions). No dependencies
beyond the workspace package-inheritance keys: the crate is
dependency-free, `no_std`, zero-allocation, and caller-backed.

## Cross-crate integration points declared but NOT wired

- CEP-149 (blocking send/recv, civ-sync + civ-sched): park/unpark of
  the sender on `QueueFull` and the receiver on `QueueEmpty` through
  the civ-sync wait-queue surface and the scheduler's block/unblock
  paths. The seam is `Channel::send`/`Channel::recv` (the per-operation
  registry re-resolution is where wake-up attaches) and
  `MessageQueue::push`/`pop` (the exact typed rejections are what the
  blocking layer turns into parks). Cited from `src/queue.rs`,
  `src/gate.rs`, `src/lib.rs`, and `Cargo.toml`.
- CEP-150 (variable-length payloads + shared-memory transport):
  replaces the fixed sixteen-byte `Message` shape; the channel
  abstraction is the stable surface. Cited from `src/message.rs`,
  `src/lib.rs`, and `Cargo.toml`.
- CEP-151 (cross-process endpoint capability transfer, civ-capability
  + civ-proc): the civ-capability table wraps `EndpointId` tokens in
  transferable, attenuable capabilities, and the process manager's exit
  path revokes a process's endpoints (registry teardown is already
  total via `revoke`). The per-operation class-and-generation check in
  this crate is the endpoint-side half of that wiring. Cited from
  `src/endpoint.rs`, `src/gate.rs`, `src/lib.rs`, and `Cargo.toml`.
- Downstream (declared in `src/lib.rs` Integration points, not wired):
  the syscall IPC layer (design.md 12.4) marshals this API; every
  kernel service that communicates by message consumes the
  send/recv/pending surface.

## Deviations and gate notes

- Severity-2 magic-number findings over comment text and over the
  u8/u16/u32/u64 type-name substrings the numeric-literal pattern
  matches are the recorded deviation 9 (not chased), per the
  conventions; the cep_lint exit code is 0 with only severity-2
  findings remaining (plus the pre-existing repo-wide CEP-90/91
  receipt-infrastructure deviation rows).
- Proof-file split: the harnesses live in `src/proofs.rs` (the
  queue-semantics harnesses CS-e36/CS-e38/CS-e40 plus the shared
  `symbolic_message` builder) and `src/proofs_endpoint.rs` (the
  endpoint-identity harnesses CS-e37/CS-e39 plus the independent
  `classify` oracle), because the FV-1 file bound in the lint
  configuration is four hundred lines and one file exceeded it. Both
  are `#[cfg(kani)]`, wired in `lib.rs`; exactly five harnesses ship.
- The register/lookup/revoke/push/pop/peek/bind/send/recv API surface
  is deliberately minimal: no statistics, no iteration, no
  configuration. The proof-side state witness reads the registry's
  `pub(crate)` slot backing through the in-crate field path (the
  operations under proof are all public API); this is declared in the
  proof file headers' CEP:ASSUMES.
- Latent compile defects in the cfg(kani)-gated proof files (invisible
  to normal builds, which skip them; they would have broken the
  central cargo kani run) were checked with the scratch kani-shim
  method (RUSTFLAGS="--cfg kani" plus a temporary shim crate providing
  `kani::any`/`kani::assume` and no-op `#[kani::proof]`/
  `#[kani::unwind]` attribute macros as a path dependency); the shim
  and dependency were removed afterwards and the manifests were
  verified byte-identical again. Findings are recorded in the agent
  work log (/agent-ctx); no defects remained after the check.
- Test matrix: `tests/ipc_tests.rs` (ten scenarios, adversarial-
  dominant, every `IpcError` arm constructed and asserted at least
  once). Host-side allocation (leaked Vec backing for the shared
  helper, stack arrays elsewhere) is test-only and marked in the test
  header CEP:ASSUMES; the code under test is allocation-free.

## Rosetta registration

- `docs/registry.json`: appended 15 entries (append-only) - function
  IDs CS-d281..CS-d290 (registry create/lookup/revoke, queue
  push/pop/peek, channel bind/send/recv, and the proof-side classify
  oracle) and proof IDs CS-e36..CS-e40 (the five harnesses).
- `docs/functions/CS/<ID>.md`: fifteen files in the mandated
  Tier 1 / Tier 2 / Silent Failure Checklist format.
- Fragment registry: `fragments/rosetta.json` (15 entries),
  `fragments/proofs.json` (5 entries, result UNVERIFIED pending the
  central cargo kani run), `fragments/smt.json` (5 entries),
  `fragments/tickets.md` (CEP-149/150/151).
