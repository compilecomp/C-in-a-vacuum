// CEP:FILE: source/kernel/civ-ac/src/lib.rs
// CEP:WHY: Wires the mandatory access-control decision path (design.md 9.2: security policy database, policy evaluator, mandatory access restrictions, default-deny rules, domain transition manager, security labels, audit records) behind one no_std surface so the kernel's access paths depend on a single proof-backed decision unit with typed failures, and records the labeling, policy-administration, and flow-analysis boundaries (tickets CEP-152, CEP-153, CEP-154) at the crate boundary.
// CEP:WHAT: Crate root for the CIV access-control engine model (design.md 9.2 access-control engine, 9.3 isolation infrastructure): module wiring for the label lattice, the policy database, the default-deny evaluator, the domain-transition manager, the permission cache, the audit ring, the error taxonomy, and the Kani harnesses.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: none; module wiring only, no runtime failure paths of its own.
// CEP:ASSUMES: The model runs over caller-provided backing stores for rules, transition edges, cache slots, and audit records; this crate allocates nothing, holds no policy source, and derives no labels from identifiers (subject labels come from process credentials and object labels from inode metadata at the CEP-152 integration); single-owner structures, not Sync or Send beyond their autotraits, until the design.md 3.5 synchronization increment defines the locking contract.
// CEP:COST: compile-time wiring only; no runtime instructions beyond the referenced modules.
// CEP:EVIDENCE: cargo test -p civ-ac; cargo kani -p civ-ac (per-harness logs land in verification/evidence/kani/ at the central run); entries in verification/proof-registry.json.
// CEP:SECURITY: This crate is the kernel's mandatory access-control decision authority (design.md 9.2, 9.3; CIV-REQ-010): every label claim, transition request, and policy query is untrusted (threat model TM-2: malicious caller), every decision fails closed, and the default is deny.
//! CIV mandatory access-control engine (design.md 9.2, 9.3).
//!
//! A host-testable model of the kernel's mandatory access-control decision
//! path. It has six parts: the compound label lattice (`label`), the bounded
//! security-policy database (`policy`), the default-deny evaluator
//! (`evaluate`), the domain-transition manager (`transition`), the
//! epoch-invalidated permission cache (`cache`), and the bounded audit ring
//! (`audit`). Nothing is allocated: every table lives in a caller-provided
//! backing store, and the policy source (loading, signing, revocation) is
//! the CEP-153 administration increment, not code in this crate.
//!
//! # The label lattice and compound dominance
//!
//! A `Label` is one confidentiality ordinal and one integrity ordinal over
//! a bounded lattice: confidentiality climbs PUBLIC, RESTRICTED,
//! CONFIDENTIAL, SECRET and integrity climbs UNTRUSTED, TRUSTED. The two
//! chains are a product order: `a.dominates(b)` holds exactly when
//! `a`'s confidentiality is at or above `b`'s AND `a`'s integrity is at or
//! above `b`'s. The relation is reflexive, transitive, and antisymmetric on
//! the pair (both directions hold only when the labels are equal). The
//! constructor `Label::new` is the typed gate: an ordinal above the lattice
//! bound is rejected with `AcError::LabelOutOfRange`, so no decision path
//! ever compares a forged label, and the level counts are powers of two so
//! a raw byte folds into the lattice with one bitwise AND (the Kani harness
//! `proof_label_dominance_exact` runs the full u8 space through the gate
//! and the masked pairs through the order).
//!
//! # Policy database and the default-deny evaluator
//!
//! `PolicyDb` holds rules over caller backing: one rule is a subject label,
//! an object label, a permission class (Read, Write, Execute), and an
//! allow-or-deny bit. Insertion rejects exact-duplicate triples (the same
//! subject, object, and permission, whatever the decision bit — a policy
//! that says both allow and deny for one triple is a defect, not a puzzle
//! for the engine to solve) and a full backing. Lookup is exact-match only:
//! no wildcard, no range, no most-specific rule. `evaluate` then decides:
//! the exact rule's bit when a rule matches, else `Decision::DenyDefault`.
//! The default is deny (design.md 9.2 default-deny rules): an empty policy
//! denies every access, and a policy that fails to mention a triple never
//! grants it. The evaluator is total: no panic over any input, and the
//! belt-and-braces `labels_valid` gate fails closed to the default-deny
//! outcome rather than trusting an unvalidated pair (the raw-ordinal wiring
//! that makes the gate load-bearing is the CEP-152 integration).
//!
//! # Domain transitions and the no-ladder-climbing policy
//!
//! `TransitionTable` holds explicit (from-label, to-label) edges. A request
//! to transition a subject from label `s` to label `t` is allowed exactly
//! when the pair `(s, t)` is in the table; the returned label is the one
//! the caller must use for every subsequent evaluation (re-labeling the
//! subject is the caller's obligation, recorded in the method contract).
//! There is no reachability computation and no composed authorization: a
//! chain `s -> m -> t` never authorizes `s -> t` unless `(s, t)` is itself
//! an explicit edge, identity transitions need their own rule, and the
//! transitive closure over the table is the security administrator's
//! responsibility, reviewed by the CEP-154 information-flow tooling. Every
//! hop is an explicit administrative act (design.md 9.2 domain transition
//! manager).
//!
//! # Permission cache and fail-closed invalidation
//!
//! `PermissionCache` is a bounded direct-mapped cache: the slot index is a
//! documented non-cryptographic multiplicative hash of the (subject,
//! object, permission) key modulo the capacity; a hit requires the full key
//! to match AND the entry's epoch to equal the cache's current epoch.
//! `invalidate` bumps the epoch (wrapping); a stale entry is never served —
//! the probe returns a typed error and the query path re-evaluates against
//! the live policy and refills. The documented property: a revoked rule
//! never serves an allow from the cache after invalidation (Kani harness
//! `proof_cache_invalidation_fail_closed`). The hash needs no
//! cryptographic strength because every hit is verified by full key
//! comparison: a colliding adversary can force re-evaluation, never a
//! wrong decision.
//!
//! # Audit ring
//!
//! `AuditRing` is a bounded FIFO of records: a decision class (Allow,
//! DenyRule, DenyDefault, TransitionAllowed, TransitionDenied) plus the
//! subject and object labels and a sequence number. Appends
//! overwrite the oldest record when full; drains return records in append
//! order; sequences are strictly monotone in the modular sense and wrap
//! after the full u32 orbit (documented residual). The ring is the
//! evidence trail every denial investigation starts from (design.md 9.2
//! audit records).
//!
//! # Failure policy
//!
//! Every fallible operation returns a typed `AcError`. Rejections are
//! transactional: a rejected insert leaves the table unchanged. Every
//! public function is total over its input space — no panic, no unwrap,
//! no silent fallback — and the failure direction of every ambiguity is
//! deny (the evaluator denies unlabeled triples, the cache refuses stale
//! entries, the transition manager refuses unlisted pairs).
//!
//! # Known subset (design.md 0.3)
//!
//! Implemented design.md 9.2/9.3 surfaces: the security-label lattice with
//! the compound order, the bounded policy database with exact-match lookup
//! and duplicate rejection, the default-deny evaluator, the mandatory
//! restrictions vocabulary (the compound order rules are written against),
//! the domain-transition manager with explicit-hop-only authorization, the
//! permission cache with epoch invalidation, and the bounded audit ring.
//! UNDEFINED at this increment, declared here rather than silently
//! assumed: the subject and object labeling from live kernel state
//! (process credentials and inode metadata; the LSM hook wiring: CEP-152),
//! policy administration (rule loading, signing, removal, the larger rule
//! capacity beyond the model bound; CEP-153), the information-flow
//! transitive-closure analysis for covert-channel review (design.md 9.6
//! and 21; CEP-154), multi-dimensional labels (compartments, categories),
//! rule granularity below the exact triple (wildcards, ranges), and the
//! audit-log persistence and tamper-evidence machinery.
//!
//! # Integration points
//!
//! Depends on: nothing at this increment. Declared future dependencies:
//! civ-proc credentials and the VFS inode metadata supplying labels
//! (CEP-152), the policy administrator loading and signing rules (CEP-153)
//! and driving `PermissionCache::invalidate` on every policy change, and
//! the CEP-154 flow-analysis tooling consuming `Label::dominates` and the
//! table walks. Depended on by: every kernel access path through the
//! `evaluate` surface (the LSM-style hook), the process manager's domain
//! transitions through `request`, and the audit consumer through the
//! drain surface.
//!
//! # Concurrency
//!
//! All structures are single-owner and not Sync or Send beyond their
//! autotraits; cross-CPU policy access requires the design.md 3.5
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

pub mod audit;
pub mod cache;
pub mod error;
pub mod evaluate;
pub mod label;
pub mod policy;
pub mod transition;

#[cfg(kani)]
mod proofs;

#[cfg(kani)]
mod proofs_state;

pub use audit::{AuditClass, AuditRecord, AuditRing, FIRST_SEQUENCE};
pub use cache::{CacheEntry, PermissionCache, EPOCH_FIRST};
pub use error::AcError;
pub use evaluate::{labels_valid, Decision};
pub use label::{
    Label, CONF_CONFIDENTIAL, CONF_MAX, CONF_PUBLIC, CONF_RESTRICTED, CONF_SECRET, INTEG_MAX,
    INTEG_TRUSTED, INTEG_UNTRUSTED,
};
pub use policy::{Permission, PolicyDb, Rule};
pub use transition::{TransitionEdge, TransitionTable};
