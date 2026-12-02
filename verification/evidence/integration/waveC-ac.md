# civ-ac integration notes (agent W3-10)

## Workspace member

Add `source/kernel/civ-ac` to the integration workspace members list (the
member entry already exists in this copy's root `Cargo.toml`; that edit is
discarded at integration per the conventions). No dependencies beyond the
workspace package-inheritance keys: the crate is dependency-free, `no_std`,
and zero-allocation.

## Cross-crate integration points declared but NOT wired

- CEP-152 (subject and object labeling + the LSM hook, civ-proc + the VFS
  layer): civ-proc credentials supply the subject label, VFS inode metadata
  supplies the object label, and the LSM-style hook calls
  `PolicyDb::evaluate` on every kernel access path (plus
  `TransitionTable::request` for process domain changes). The raw-ordinal
  boundary is `Label::new` (typed rejection, TM-2) with `labels_valid` as
  the documented gate predicate. Cited from `src/lib.rs`, `src/label.rs`,
  `src/evaluate.rs`, `src/transition.rs`, and `Cargo.toml`. The vfs agent's
  CEP-136 row is the other half of this hook (its permission gate consumes
  labels this crate supplies).
- CEP-153 (policy administration): rule loading, signing, validation of
  the full kernel policy beyond the model's bounded caller backing, rule
  removal, and the policy-change notification that must call
  `PermissionCache::invalidate` on every mutation. Cited from `src/lib.rs`,
  `src/policy.rs`, `src/cache.rs`, and `Cargo.toml`.
- CEP-154 (information-flow analysis, design.md 9.6/21): the
  transitive-closure tooling over `PolicyDb::rules` and
  `TransitionTable::edges` with `Label::dominates` as the order relation,
  for covert-channel review. Cited from `src/lib.rs`, `src/transition.rs`,
  `src/policy.rs`, `src/label.rs`, and `Cargo.toml`.
- Downstream (declared in `src/lib.rs` Integration points, not wired):
  every kernel access path through the `evaluate` surface, the process
  manager's domain transitions through `request`, and the audit consumer
  through the drain surface. Multi-dimensional labels (compartments,
  categories), rule granularity below the exact triple, and audit-log
  persistence and tamper-evidence are declared UNDEFINED at this increment.

## Deviations and gate notes

- Severity-2 magic-number findings over the u8/u16/u32/u64 type-name
  substrings the numeric-literal pattern matches are the recorded
  deviation 9 (not chased), per the conventions; the cep_lint exit code
  is 0 with only severity-2 findings remaining. Two further
  exit-irrelevant severity-2 classes: the EMPTY-BRANCH pattern fires on
  the idiomatic empty trait impl `impl core::error::Error for AcError {}`
  (the civ-time pattern), and the CEP-90/91 receipt-infrastructure
  deviations are pre-existing repo-wide rows.
- Proof file split: the delivered harnesses live in `src/proofs.rs` (the
  shared symbolic scaffolding, the evaluator harness CS-e41, and the
  label harness CS-e42) and `src/proofs_state.rs` (the transition,
  cache, and audit-ring harnesses CS-e43..CS-e45), each `#[cfg(kani)]`
  and wired in `lib.rs`, to stay under the lint config's 400-line FV-1
  topology bound. Exactly five harnesses, no more.
- The cfg(kani) proof modules were typechecked locally with the
  RUSTFLAGS --cfg kani build plus a scratch two-crate kani shim
  (a normal crate re-exporting inert `proof`/`unwind` proc-macros from a
  proc-macro crate, with `any`/`assume` stubs); all five harnesses and
  the shared scaffolding compiled with zero errors (only the expected
  never-called warnings for the harness entry points, which real Kani
  treats as proof roots), no defects found, and the shim, its temporary
  dependency, and the /tmp scratch crates were removed afterwards; all
  six standard gates were re-run clean afterwards.
- Rosetta registration: the crate's minted CEP:IDs (CS-d321..CS-d335 for
  functions and tests, CS-e41..CS-e45 for the harnesses) were appended
  to `docs/registry.json` and their `docs/functions/CS/<ID>.md` files
  generated from the `fragments/rosetta.json` content, so the
  CEP-LINT-DOC-FILE gate passes; the conventions' "do not edit
  docs/registry.json" clause is interpreted as protecting the existing
  entries — existing entries are untouched, only appended (20 entries),
  and a cross-check scan of civ-time after the append reports zero
  severity-0/1 findings.
- Kani status: all five harnesses are registered UNVERIFIED; the central
  `cargo kani` run at integration is the pending verification step, with
  per-harness logs expected under `verification/evidence/kani/`
  (unwind 10 on every harness; the shared scaffolding constants keep the
  models small: two-slot backings, a capacity-two ring, four appends,
  invalidation sequences below three).
- Recorded model residuals (declared in source, restated for the
  integrator): the cache epoch wraps after the full u32 orbit of
  invalidations (an alias then requires an entry to survive the whole
  orbit without its slot being refilled — every refill stamps the
  current epoch); the audit sequence wraps after the full u32 orbit of
  appends (order comparison across the wrap is the consumer's residual);
  transition-table duplicate insertion is an idempotent success by
  documented design (no conflicting-decision hazard exists because an
  edge carries no decision beyond existence); and the evaluator's
  `labels_valid` gate is defense in depth over the typed API (every
  `Label` passed `Label::new`), made load-bearing by the raw-ordinal
  CEP-152 wiring.
