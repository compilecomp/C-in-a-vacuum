// CEP:FILE: source/kernel/civ-ac/tests/ac_tests.rs
// CEP:WHAT: Adversarial-dominant test matrix for the access-control engine: out-of-lattice label rejection, compound dominance and antisymmetry, duplicate and capacity rejection, empty-backing rejection, exact-rule versus default-deny evaluation, explicit-edge transition authorization with the no-ladder-climbing chain, idempotent transition insertion, fail-closed cache invalidation with stale and miss arms, overwrite-oldest FIFO audit draining, and the taxonomy, mapping, and gate middle scenario.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 9.2 (CIV-REQ-010) makes default-deny, no-escalation, fail-closed invalidation, and FIFO evidence the properties the kernel must see pinned before any access path trusts the engine.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation for leaked backings, none in the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation); the scenarios drive bounded table sizes only.
// CEP:EVIDENCE: cargo test -p civ-ac output.
// CEP:SECURITY: Scenarios model the TM-2 adversary: forged label ordinals, replayed rules and edges, crafted cache keys, revoked rules, drained rings, and escalation attempts.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-ac Label, PolicyDb, Decision, labels_valid, TransitionTable, PermissionCache, AuditRing, AcError taxonomy
// CEP:TEST-QUOTA: 10 scenarios per change; Kani bounded proofs per proofs.rs (5 harnesses)
// CEP:TEST-DISTRIBUTION: 9 worst-case/adversarial (90%), 1 middle (10%); happy paths are embedded inside the evaluation, transition, and cache scenarios
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-ac output

//! Adversarial tests for the access-control engine.

use civ_ac::audit::{AuditClass, AuditRecord, AuditRing, FIRST_SEQUENCE};
use civ_ac::cache::{CacheEntry, PermissionCache};
use civ_ac::label::{
    Label, CONF_CONFIDENTIAL, CONF_MAX, CONF_PUBLIC, CONF_RESTRICTED, CONF_SECRET, INTEG_MAX,
    INTEG_TRUSTED, INTEG_UNTRUSTED,
};
use civ_ac::policy::{Permission, PolicyDb, Rule};
use civ_ac::transition::{TransitionEdge, TransitionTable};
use civ_ac::{labels_valid, AcError, Decision, EPOCH_FIRST};

/// The rule capacity of the stack-backed policy scenarios.
const POLICY_SLOTS: usize = 2;

/// The edge capacity of the stack-backed transition scenarios.
const EDGE_SLOTS: usize = 2;

/// The slot capacity of the leak-backed cache scenarios.
const CACHE_SLOTS: usize = 4;

/// The capacity of the leak-backed audit ring scenarios.
const RING_CAPACITY: usize = 2;

/// The number of records the audit scenario appends (above the ring
/// capacity, so overwrite-oldest is exercised).
const APPEND_COUNT: u32 = 3;

/// The sequence of the second appended audit record.
const SECOND_SEQUENCE: u32 = FIRST_SEQUENCE + 1;

/// The sequence of the third appended audit record.
const THIRD_SEQUENCE: u32 = SECOND_SEQUENCE + 1;

/// The number of AcError variants the taxonomy scenario covers.
const ERROR_VARIANT_COUNT: usize = 9;

/// Builds an in-lattice test label through the validated constructor.
// CEP:WHAT: Builds one in-lattice label for the scenarios.
// CEP:WHY: Shared scaffolding keeps every scenario label on the constructor path (the production path), not a test bypass.
// CEP:STATUS: complete
// CEP:FAILURE: A failing expectation aborts the test run; the caller only passes the named lattice constants.
// CEP:ASSUMES: Host test target; arguments are in-lattice constants.
// CEP:COST: O(1); no allocation.
// CEP:EVIDENCE: used across the matrix.
fn label(conf: u8, integ: u8) -> Label {
    Label::new(conf, integ).expect("in-lattice test label")
}

/// Builds a policy over a leaked backing loaded with the given rules.
// CEP:WHAT: Builds one loaded policy database over leaked backing.
// CEP:WHY: Shared scaffolding; the deliberate leak stands in for kernel-owned policy memory while the code under test stays allocation-free.
// CEP:STATUS: complete
// CEP:FAILURE: A failing expectation aborts the test run; callers pass distinct triples so inserts fit.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding; the backing holds the rule count clamped to at least one slot.
// CEP:COST: O(rules) construction plus inserts.
// CEP:EVIDENCE: the evaluation and cache scenarios.
fn built_policy(rules: &[Rule]) -> PolicyDb<'static> {
    let slots = rules.len().max(1);
    let backing: &'static mut [Rule] = Box::leak(vec![Rule::default(); slots].into_boxed_slice());
    let mut policy = PolicyDb::new(backing).expect("test policy configuration");
    for rule in rules {
        policy.insert(*rule).expect("test rule fits the backing");
    }
    policy
}

/// Builds a transition table over a leaked backing loaded with the edges.
// CEP:WHAT: Builds one loaded transition table over leaked backing.
// CEP:WHY: Shared scaffolding for the transition scenarios; the leak stands in for kernel-owned table memory.
// CEP:STATUS: complete
// CEP:FAILURE: A failing expectation aborts the test run; the backing holds the edge count clamped to at least one slot.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding.
// CEP:COST: O(edges) construction plus inserts.
// CEP:EVIDENCE: the transition scenarios.
fn built_table(edges: &[TransitionEdge]) -> TransitionTable<'static> {
    let slots = edges.len().max(1);
    let backing: &'static mut [TransitionEdge] =
        Box::leak(vec![TransitionEdge::default(); slots].into_boxed_slice());
    let mut table = TransitionTable::new(backing).expect("test table configuration");
    for edge in edges {
        table.insert(*edge).expect("test edge fits the backing");
    }
    table
}

/// Builds a cache over a leaked backing of the scenario capacity.
// CEP:WHAT: Builds one empty permission cache over leaked backing.
// CEP:WHY: Shared scaffolding for the cache scenarios; the leak stands in for kernel-owned cache memory.
// CEP:STATUS: complete
// CEP:FAILURE: A failing expectation aborts the test run.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding.
// CEP:COST: O(CACHE_SLOTS) construction.
// CEP:EVIDENCE: the invalidation scenario.
fn built_cache() -> PermissionCache<'static> {
    let backing: &'static mut [CacheEntry] =
        Box::leak(vec![CacheEntry::empty(); CACHE_SLOTS].into_boxed_slice());
    PermissionCache::new(backing).expect("test cache configuration")
}

/// Builds an audit ring over a leaked backing of the scenario capacity.
// CEP:WHAT: Builds one empty audit ring over leaked backing.
// CEP:WHY: Shared scaffolding for the audit scenarios; the leak stands in for kernel-owned ring memory.
// CEP:STATUS: complete
// CEP:FAILURE: A failing expectation aborts the test run.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding.
// CEP:COST: O(RING_CAPACITY) construction.
// CEP:EVIDENCE: the FIFO scenario.
fn built_ring() -> AuditRing<'static> {
    let backing: &'static mut [AuditRecord] =
        Box::leak(vec![AuditRecord::default(); RING_CAPACITY].into_boxed_slice());
    AuditRing::new(backing).expect("test ring configuration")
}

/// The middle scenario: the taxonomy renders, the decision and
/// transition mappings are exact, and every lattice point passes the
/// evaluator's label gate.
// CEP:ID: CS-d328
// CEP:WHAT: Pins the error taxonomy's rendering, the audit class mappings, and the label gate over the full lattice.
// CEP:WHY: The taxonomy and mappings are the audit vocabulary every other scenario relies on, and the gate is the evaluator's defense-in-depth premise; the full-lattice sweep is the exhaustive middle path.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the test run.
// CEP:ASSUMES: Host test target; the lattice constants are the production constants.
// CEP:COST: O(lattice size) for the gate sweep.
// CEP:EVIDENCE: cargo test -p civ-ac output.
#[test]
fn test_taxonomy_display_class_mapping_and_label_gate() {
    let variants = [
        AcError::LabelOutOfRange,
        AcError::RuleDuplicate,
        AcError::PolicyFull,
        AcError::TransitionNotAllowed,
        AcError::TransitionTableFull,
        AcError::CacheStale,
        AcError::CacheMiss,
        AcError::AuditEmpty,
        AcError::BackingTooSmall,
    ];
    assert_eq!(variants.len(), ERROR_VARIANT_COUNT);
    for variant in &variants {
        assert!(!variant.to_string().is_empty());
    }
    assert_eq!(
        AcError::BackingTooSmall.to_string(),
        "backing store needs at least one entry"
    );
    assert_eq!(
        AcError::TransitionNotAllowed.to_string(),
        "transition pair has no explicit rule"
    );
    assert_eq!(
        AuditClass::from_decision(Decision::Allow),
        AuditClass::Allow
    );
    assert_eq!(
        AuditClass::from_decision(Decision::DenyRule),
        AuditClass::DenyRule
    );
    assert_eq!(
        AuditClass::from_decision(Decision::DenyDefault),
        AuditClass::DenyDefault
    );
    assert_eq!(
        AuditClass::from_transition(true),
        AuditClass::TransitionAllowed
    );
    assert_eq!(
        AuditClass::from_transition(false),
        AuditClass::TransitionDenied
    );
    for conf in 0..=CONF_MAX {
        for integ in 0..=INTEG_MAX {
            let subject = label(conf, integ);
            let object = label(CONF_MAX, INTEG_MAX);
            assert!(labels_valid(subject, object));
        }
    }
}

/// The constructor rejects out-of-lattice ordinals with the typed
/// error and accepts the lattice top.
// CEP:WHAT: Pins the Label constructor's rejection boundary.
// CEP:WHY: The constructor is the TM-2 gate that keeps forged ordinals out of every decision; the boundary values are the worst cases.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-ac output.
#[test]
fn test_label_constructor_rejects_out_of_lattice() {
    let top = label(CONF_MAX, INTEG_MAX);
    let over_conf = Label::new(CONF_MAX.wrapping_add(1), INTEG_MAX);
    let over_integ = Label::new(CONF_PUBLIC, INTEG_MAX.wrapping_add(1));
    let wild = Label::new(u8::MAX, u8::MAX);
    assert_eq!(
        (top.confidentiality(), top.integrity()),
        (CONF_MAX, INTEG_MAX)
    );
    assert_eq!(over_conf, Err(AcError::LabelOutOfRange));
    assert_eq!(over_integ, Err(AcError::LabelOutOfRange));
    assert_eq!(wild, Err(AcError::LabelOutOfRange));
}

/// Dominance is the exact compound order, and mutual dominance holds
/// only on equal labels.
// CEP:ID: CS-d329
// CEP:WHAT: Pins the compound order's boundary pairs and the antisymmetry law over the scenario label set.
// CEP:WHY: design.md 9.2 mandatory access restrictions: the order is the vocabulary rules are written against; the incomparable pairs (high secrecy with low integrity) are the worst cases for the compound conjunction.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the test run.
// CEP:ASSUMES: Host test target; the scenario labels cover comparable, incomparable, and equal pairs.
// CEP:COST: O(pair count squared) on a four-label set.
// CEP:EVIDENCE: cargo test -p civ-ac output.
#[test]
fn test_label_dominance_compound_order_and_antisymmetry() {
    let low = label(CONF_PUBLIC, INTEG_UNTRUSTED);
    let high = label(CONF_SECRET, INTEG_TRUSTED);
    let lateral = label(CONF_SECRET, INTEG_UNTRUSTED);
    let deep = label(CONF_PUBLIC, INTEG_TRUSTED);
    assert!(high.dominates(low));
    assert!(low.dominates(low));
    assert!(high.dominates(lateral));
    assert!(!lateral.dominates(high));
    assert!(!deep.dominates(lateral));
    assert!(!lateral.dominates(deep));
    for left in [low, high, lateral, deep] {
        for right in [low, high, lateral, deep] {
            let mutual = left.dominates(right) && right.dominates(left);
            assert_eq!(mutual, left == right);
        }
    }
}

/// Insertion rejects an exact-duplicate triple whatever the decision
/// bit and rejects capacity exhaustion transactionally.
// CEP:ID: CS-d333
// CEP:WHAT: Pins the policy insert gates (duplicate and full).
// CEP:WHY: A policy that states both allow and deny for one triple is a defect; the database must reject the second statement rather than resolve it, and the full boundary must mutate nothing.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the test run.
// CEP:ASSUMES: Host test target; the stack backing holds exactly the scenario capacity.
// CEP:COST: O(POLICY_SLOTS) per insert.
// CEP:EVIDENCE: cargo test -p civ-ac output.
#[test]
fn test_policy_rejects_duplicate_and_full() {
    let mut backing = [Rule::default(); POLICY_SLOTS];
    let mut policy = PolicyDb::new(&mut backing).expect("test configuration");
    let rule = Rule {
        subject: label(CONF_CONFIDENTIAL, INTEG_TRUSTED),
        object: label(CONF_RESTRICTED, INTEG_UNTRUSTED),
        permission: Permission::Read,
        allow: true,
    };
    assert!(policy.insert(rule).is_ok());
    assert_eq!(policy.insert(rule), Err(AcError::RuleDuplicate));
    assert_eq!(
        policy.insert(Rule {
            allow: false,
            ..rule
        }),
        Err(AcError::RuleDuplicate)
    );
    assert!(policy
        .insert(Rule {
            permission: Permission::Write,
            ..rule
        })
        .is_ok());
    assert_eq!(
        policy.insert(Rule {
            subject: label(CONF_SECRET, INTEG_TRUSTED),
            ..rule
        }),
        Err(AcError::PolicyFull)
    );
    assert_eq!(policy.len(), POLICY_SLOTS);
}

/// Every bounded structure rejects a zero-length backing.
// CEP:WHAT: Pins the BackingTooSmall constructor arm for all four structures.
// CEP:WHY: The capacity contract is enforced at construction; the zero-length backing is the worst case for every constructor.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: O(1) per constructor call.
// CEP:EVIDENCE: cargo test -p civ-ac output.
#[test]
fn test_structures_reject_empty_backing() {
    let mut rules: [Rule; 0] = [];
    let mut edges: [TransitionEdge; 0] = [];
    let mut slots: [CacheEntry; 0] = [];
    let mut records: [AuditRecord; 0] = [];
    assert_eq!(
        PolicyDb::new(&mut rules).err(),
        Some(AcError::BackingTooSmall)
    );
    assert_eq!(
        TransitionTable::new(&mut edges).err(),
        Some(AcError::BackingTooSmall)
    );
    assert_eq!(
        PermissionCache::new(&mut slots).err(),
        Some(AcError::BackingTooSmall)
    );
    assert_eq!(
        AuditRing::new(&mut records).err(),
        Some(AcError::BackingTooSmall)
    );
}

/// Evaluation is the exact rule when one matches, the default deny
/// otherwise, and the empty policy denies everything.
// CEP:ID: CS-d330
// CEP:WHAT: Pins the evaluator's exact-match and default-deny arms, including the permission-mismatch and subject-mismatch misses.
// CEP:WHY: design.md 9.2 default-deny rules (CIV-REQ-010): every miss shape (empty policy, wrong class, wrong subject) must land on the default deny.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the test run.
// CEP:ASSUMES: Host test target; the leak-backed policies hold the scenario rules.
// CEP:COST: O(rules) per evaluation.
// CEP:EVIDENCE: cargo test -p civ-ac output.
#[test]
fn test_evaluate_exact_rule_and_default_deny() {
    let subject = label(CONF_CONFIDENTIAL, INTEG_TRUSTED);
    let object = label(CONF_SECRET, INTEG_UNTRUSTED);
    let allow_read = Rule {
        subject,
        object,
        permission: Permission::Read,
        allow: true,
    };
    let deny_write = Rule {
        subject,
        object,
        permission: Permission::Write,
        allow: false,
    };
    let empty = built_policy(&[]);
    assert_eq!(
        empty.evaluate(subject, object, Permission::Read),
        Decision::DenyDefault
    );
    let policy = built_policy(&[allow_read, deny_write]);
    assert_eq!(
        policy.evaluate(subject, object, Permission::Read),
        Decision::Allow
    );
    assert_eq!(
        policy.evaluate(subject, object, Permission::Write),
        Decision::DenyRule
    );
    assert_eq!(
        policy.evaluate(subject, object, Permission::Execute),
        Decision::DenyDefault
    );
    assert_eq!(
        policy.evaluate(label(CONF_PUBLIC, INTEG_TRUSTED), object, Permission::Read),
        Decision::DenyDefault
    );
}

/// A transition is authorized exactly for the listed pair: the reverse
/// hop, the escalation, the identity, and the two-hop chain all deny
/// without their own rules.
// CEP:ID: CS-d334
// CEP:WHAT: Pins the explicit-edge-only authorization arms, including the composed-route ladder.
// CEP:WHY: design.md 9.2 domain transition manager (CIV-REQ-010): no derived, composed, or transitive grants — each hop is its own administrative act.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the test run.
// CEP:ASSUMES: Host test target; the leak-backed tables hold the scenario edges.
// CEP:COST: O(edges) per request.
// CEP:EVIDENCE: cargo test -p civ-ac output.
#[test]
fn test_transition_requires_explicit_edge() {
    let low = label(CONF_PUBLIC, INTEG_UNTRUSTED);
    let mid = label(CONF_CONFIDENTIAL, INTEG_TRUSTED);
    let high = label(CONF_SECRET, INTEG_TRUSTED);
    let table = built_table(&[TransitionEdge { from: low, to: mid }]);
    assert_eq!(table.request(low, mid), Ok(mid));
    assert_eq!(table.request(mid, low), Err(AcError::TransitionNotAllowed));
    assert_eq!(table.request(low, high), Err(AcError::TransitionNotAllowed));
    assert_eq!(table.request(low, low), Err(AcError::TransitionNotAllowed));
    let chained = built_table(&[
        TransitionEdge { from: low, to: mid },
        TransitionEdge {
            from: mid,
            to: high,
        },
    ]);
    assert_eq!(
        chained.request(low, high),
        Err(AcError::TransitionNotAllowed)
    );
}

/// Transition insertion is idempotent for a replayed pair and rejects
/// capacity exhaustion.
// CEP:ID: CS-d335
// CEP:WHAT: Pins the transition insert gates (idempotent duplicate, full).
// CEP:WHY: Administrative replay must be harmless and the capacity boundary must hold; both are the worst cases for the insert path.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the test run.
// CEP:ASSUMES: Host test target; the stack backing holds exactly the scenario capacity.
// CEP:COST: O(EDGE_SLOTS) per insert.
// CEP:EVIDENCE: cargo test -p civ-ac output.
#[test]
fn test_transition_table_capacity_and_idempotent_insert() {
    let mut backing = [TransitionEdge::default(); EDGE_SLOTS];
    let mut table = TransitionTable::new(&mut backing).expect("test configuration");
    let edge = TransitionEdge {
        from: label(CONF_PUBLIC, INTEG_UNTRUSTED),
        to: label(CONF_RESTRICTED, INTEG_TRUSTED),
    };
    table.insert(edge).expect("first edge fits");
    assert!(table.insert(edge).is_ok());
    assert_eq!(table.len(), 1);
    let other = TransitionEdge {
        from: label(CONF_SECRET, INTEG_UNTRUSTED),
        to: label(CONF_PUBLIC, INTEG_TRUSTED),
    };
    assert!(table.insert(other).is_ok());
    assert_eq!(
        table.insert(TransitionEdge {
            from: label(CONF_RESTRICTED, INTEG_UNTRUSTED),
            to: label(CONF_SECRET, INTEG_TRUSTED),
        }),
        Err(AcError::TransitionTableFull)
    );
}

/// Cache invalidation fails closed: the stale entry serves the typed
/// stale error, the revoked rule re-decides as the live policy says,
/// and an absent key serves the typed miss.
// CEP:ID: CS-d331
// CEP:WHAT: Pins the cache's hit, stale, recompute-refill, and miss arms around one invalidation.
// CEP:WHY: design.md 9.2 permission cache and invalidation (CIV-REQ-010): a revoked rule must never come back out of the cache, and the crafted-key miss must be typed (TM-2).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the test run.
// CEP:ASSUMES: Host test target; the grant policy holds the exact allow rule and the post-invalidation policy holds none (the revocation model).
// CEP:COST: O(1) probes; O(rules) on the recompute path.
// CEP:EVIDENCE: cargo test -p civ-ac output.
#[test]
fn test_cache_invalidation_fails_closed() {
    let subject = label(CONF_SECRET, INTEG_TRUSTED);
    let object = label(CONF_PUBLIC, INTEG_UNTRUSTED);
    let class = Permission::Execute;
    let grant = Rule {
        subject,
        object,
        permission: class,
        allow: true,
    };
    let policy = built_policy(&[grant]);
    let mut cache = built_cache();
    assert_eq!(
        cache.query(&policy, subject, object, class),
        Decision::Allow
    );
    assert_eq!(cache.probe(subject, object, class), Ok(Decision::Allow));
    cache.invalidate();
    assert_eq!(cache.epoch(), EPOCH_FIRST + 1);
    assert_eq!(
        cache.probe(subject, object, class),
        Err(AcError::CacheStale)
    );
    let revoked = built_policy(&[]);
    assert_eq!(
        cache.query(&revoked, subject, object, class),
        Decision::DenyDefault
    );
    assert_eq!(
        cache.probe(subject, object, class),
        Ok(Decision::DenyDefault)
    );
    assert_eq!(
        cache.probe(
            label(CONF_RESTRICTED, INTEG_UNTRUSTED),
            object,
            Permission::Read
        ),
        Err(AcError::CacheMiss)
    );
}

/// The audit ring drains FIFO, overwrites the oldest when full, keeps
/// the sequence on the monotone progression, and fails closed when
/// exhausted.
// CEP:ID: CS-d332
// CEP:WHAT: Pins the overwrite-oldest capacity bound, the FIFO drain order with exact record content, and the exhaustion arm.
// CEP:WHY: design.md 9.2 audit records (CIV-REQ-010): the drained stream must reconstruct the append history exactly under the documented bounded-memory trade.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the test run.
// CEP:ASSUMES: Host test target; the ring capacity is below the append count so the oldest record is dropped.
// CEP:COST: O(1) per append and drain.
// CEP:EVIDENCE: cargo test -p civ-ac output.
#[test]
fn test_audit_fifo_overwrite_oldest_and_bound() {
    let mut ring = built_ring();
    let first = label(CONF_PUBLIC, INTEG_UNTRUSTED);
    let second = label(CONF_RESTRICTED, INTEG_UNTRUSTED);
    let third = label(CONF_CONFIDENTIAL, INTEG_TRUSTED);
    ring.append(AuditClass::Allow, first, first);
    ring.append(AuditClass::DenyRule, second, second);
    ring.append(AuditClass::DenyDefault, third, third);
    assert_eq!(ring.len(), RING_CAPACITY);
    assert_eq!(ring.next_sequence(), FIRST_SEQUENCE + APPEND_COUNT);
    let survivor = ring.drain().expect("the ring holds records");
    assert_eq!(
        (survivor.class, survivor.subject, survivor.sequence),
        (AuditClass::DenyRule, second, SECOND_SEQUENCE)
    );
    let newest = ring.drain().expect("the ring holds records");
    assert_eq!(
        (newest.class, newest.subject, newest.sequence),
        (AuditClass::DenyDefault, third, THIRD_SEQUENCE)
    );
    assert_eq!(ring.drain(), Err(AcError::AuditEmpty));
}
