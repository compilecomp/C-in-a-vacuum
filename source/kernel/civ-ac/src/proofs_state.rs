// CEP:FILE: source/kernel/civ-ac/src/proofs_state.rs
// CEP:WHAT: The stateful-structure Kani harnesses for the access-control engine: explicit-hop-only transition authorization including the composed-hop property, fail-closed cache invalidation over a bounded epoch-bump sequence, and the FIFO audit ring over bounded symbolic appends; the shared symbolic scaffolding lives in the sibling proofs module.
// CEP:WHY: design.md 9.2 (CIV-REQ-010) makes the no-escalation, fail-closed-invalidation, and FIFO evidence properties mechanical obligations (standards 54.1 FV prime law), discharged against the shipped source with bounded symbolic models; the split keeps every FV-1 file under the topology bound.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded models (constants from the proofs module): transition and policy backings of two slots with symbolic counts up to the bound, a cache backing of two slots, an audit ring of capacity two with up to four symbolic appends, and an invalidation sequence below three bumps; symbolic labels are masked into the lattice by the shared helpers.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-ac --harness proof_<name> per entry; logs land in verification/evidence/kani/ at the central run; status per verification/proof-registry.json.
// CEP:SECURITY: The harnesses model the TM-2 adversary: unlisted transition targets, crafted cache keys, revoked rules, and bounded replay sequences.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at the central run)
// CEP:FV-SCRIPT: cargo kani -p civ-ac --harness proof_transition_no_escalation_without_rule (and the two sibling harnesses in this module)
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: The harnesses exercise the exact shipped source over bounded symbolic domains (per-harness bounds in each block's CEP:ASSUMES); unbounded universality is NOT claimed — larger edge counts, cache capacities, ring capacities, and append counts are pinned by the adversarial unit matrix in tests/ac_tests.rs.
// CEP:FV-AXIOMS: none
//! Stateful-structure Kani harnesses (transition, cache, audit ring).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::audit::{AuditClass, AuditRecord, AuditRing, FIRST_SEQUENCE};
use crate::cache::{CacheEntry, PermissionCache};
use crate::error::AcError;
use crate::label::Label;
use crate::policy::{PolicyDb, Rule};
use crate::proofs::{
    symbolic_class, symbolic_label, symbolic_permission, INVALIDATION_BUMPS, PROOF_APPEND_COUNT,
    PROOF_CACHE_SLOTS, PROOF_EDGES, PROOF_RING_CAPACITY, PROOF_RULES,
};
use crate::transition::{TransitionEdge, TransitionTable};
use crate::Decision;

/// Harness: no escalation without a rule. Over a transition table of
/// two slots loaded with a symbolic edge count and fully symbolic
/// edges, and a fully symbolic request pair, the request is allowed
/// exactly when the pair is an explicit edge, the granted label is the
/// requested target, and the composed hop of two explicit edges is
/// authorized only when the composed pair is itself an explicit edge
/// (no ladder climbing, no bypass path).
// CEP:ID: CS-e43
// CEP:WHAT: Proves transition authorization is exact pair membership, including the composed-hop property, over symbolic pairs and bounded symbolic edge sets.
// CEP:WHY: design.md 9.2 domain transition manager (CIV-REQ-010): each hop needs its own explicit rule; the transitive closure is the administrator's scope, never the engine's (TM-2: the target label is untrusted).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample.
// CEP:ASSUMES: Bounded model: edge counts up to two over a two-slot backing (duplicate inserts are idempotent), symbolic masked labels; unwind ten covers the triple-nested membership scans.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-ac --harness proof_transition_no_escalation_without_rule; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(10)]
fn proof_transition_no_escalation_without_rule() {
    let mut backing = [TransitionEdge::default(); PROOF_EDGES];
    let mut table = TransitionTable::new(&mut backing).unwrap();
    let mut reference: [TransitionEdge; PROOF_EDGES] = [TransitionEdge::default(); PROOF_EDGES];
    let mut reference_len: usize = 0;
    let edge_count: u8 = kani::any();
    kani::assume(edge_count <= PROOF_EDGES as u8);
    for index in 0..PROOF_EDGES {
        if (index as u8) < edge_count {
            let from = symbolic_label(kani::any(), kani::any());
            let to = symbolic_label(kani::any(), kani::any());
            let edge = TransitionEdge { from, to };
            if table.insert(edge).is_ok() {
                reference[reference_len] = edge;
                reference_len += 1;
            }
        }
    }
    let subject = symbolic_label(kani::any(), kani::any());
    let target = symbolic_label(kani::any(), kani::any());
    let outcome = table.request(subject, target);
    let mut allowed = false;
    for index in 0..reference_len {
        if reference[index].from == subject && reference[index].to == target {
            allowed = true;
        }
    }
    assert_eq!(
        outcome.is_ok(),
        allowed,
        "authorization disagrees with exact pair membership"
    );
    if let Ok(new_label) = outcome {
        assert_eq!(
            new_label, target,
            "a granted transition returned a foreign label"
        );
    }
    for outer in 0..reference_len {
        for inner in 0..reference_len {
            if reference[outer].to == reference[inner].from {
                let composed = table
                    .request(reference[outer].from, reference[inner].to)
                    .is_ok();
                let mut composed_present = false;
                for scan in 0..reference_len {
                    if reference[scan].from == reference[outer].from
                        && reference[scan].to == reference[inner].to
                    {
                        composed_present = true;
                    }
                }
                assert_eq!(
                    composed, composed_present,
                    "a chained hop was authorized without its own rule"
                );
            }
        }
    }
}

/// Harness: fail-closed cache invalidation. After a bounded sequence of
/// epoch bumps (below three), a probe of the previously filled key
/// returns the typed stale error exactly — never the cached allow —
/// and the recompute path against a rule-free policy refills the fresh
/// default-deny decision; a second symbolic key's query always agrees
/// with the live policy's evaluation and refills servably. A revoked
/// rule never serves an allow from the cache after invalidation. With
/// zero bumps no revocation happened, so the cached allow keeps serving
/// and the live allow policy keeps returning Allow: the accelerator
/// contract holds in both directions (the cache is invisible to the
/// decision, never a widening).
// CEP:ID: CS-e44
// CEP:WHAT: Proves the cache's hit condition requires an epoch match, stale entries never serve, and the recompute path fills the live policy's fresh decision.
// CEP:WHY: design.md 9.2 permission cache and permission invalidation (CIV-REQ-010): the cache must be an accelerator that cannot widen access — revocation must stick through the cache (TM-2: crafted keys and revoked rules).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample.
// CEP:ASSUMES: Bounded model: an epoch-bump count below three over a two-slot cache, one exact allow rule in the fill policy and none in the recompute policy, symbolic masked labels and classes; unwind ten.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-ac --harness proof_cache_invalidation_fail_closed; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(10)]
fn proof_cache_invalidation_fail_closed() {
    let mut allow_backing = [Rule::default(); PROOF_RULES];
    let mut allow_policy = PolicyDb::new(&mut allow_backing).unwrap();
    let mut empty_backing = [Rule::default(); PROOF_RULES];
    let empty_policy = PolicyDb::new(&mut empty_backing).unwrap();
    let subject = symbolic_label(kani::any(), kani::any());
    let object = symbolic_label(kani::any(), kani::any());
    let permission = symbolic_permission(kani::any());
    allow_policy
        .insert(Rule {
            subject,
            object,
            permission,
            allow: true,
        })
        .unwrap();
    let mut cache_backing = [CacheEntry::empty(); PROOF_CACHE_SLOTS];
    let mut cache = PermissionCache::new(&mut cache_backing).unwrap();
    let filled = cache.query(&allow_policy, subject, object, permission);
    assert_eq!(filled, Decision::Allow, "the exact allow rule did not fill");
    assert_eq!(
        cache.probe(subject, object, permission),
        Ok(Decision::Allow),
        "the fresh entry did not serve"
    );
    let bumps: u8 = kani::any();
    kani::assume(bumps < INVALIDATION_BUMPS);
    for _ in 0..bumps {
        cache.invalidate();
    }
    if bumps > 0 {
        assert_eq!(
            cache.probe(subject, object, permission),
            Err(AcError::CacheStale),
            "a stale entry served after invalidation"
        );
        let refreshed = cache.query(&empty_policy, subject, object, permission);
        assert_eq!(
            refreshed,
            Decision::DenyDefault,
            "the rule-free policy granted access"
        );
        assert_eq!(
            cache.probe(subject, object, permission),
            Ok(Decision::DenyDefault),
            "the recompute path did not fill the fresh decision"
        );
        let other_subject = symbolic_label(kani::any(), kani::any());
        let other_object = symbolic_label(kani::any(), kani::any());
        let other_permission = symbolic_permission(kani::any());
        let other_decision =
            cache.query(&empty_policy, other_subject, other_object, other_permission);
        assert_eq!(
            other_decision,
            empty_policy.evaluate(other_subject, other_object, other_permission),
            "query disagreed with the live policy"
        );
        assert_eq!(
            cache.probe(other_subject, other_object, other_permission),
            Ok(other_decision),
            "the recompute path did not fill the other key"
        );
    } else {
        assert_eq!(
            cache.probe(subject, object, permission),
            Ok(Decision::Allow),
            "the fresh entry stopped serving without invalidation"
        );
        assert_eq!(
            cache.query(&allow_policy, subject, object, permission),
            Decision::Allow,
            "the live allow rule stopped serving without revocation"
        );
    }
}

/// Harness: FIFO and the exact capacity bound. Over a ring of capacity
/// two loaded with a bounded symbolic count of appends (up to four,
/// above the capacity so overwrite-oldest is exercised) with fully
/// symbolic classes and labels, the occupancy equals the append count
/// clamped to the capacity, the drained stream is exactly the newest
/// survivors in append order with sequences on the monotone
/// progression, the exhausted ring fails closed with AuditEmpty, and
/// the next append continues the progression without reusing a drained
/// value.
// CEP:ID: CS-e45
// CEP:WHAT: Proves the audit ring's FIFO drain order, overwrite-oldest capacity bound, sequence monotonicity, and closed exhaustion over bounded symbolic appends.
// CEP:WHY: design.md 9.2 audit records (CIV-REQ-010): the evidence trail must reconstruct the decision history exactly under the documented bounded-memory trade.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample.
// CEP:ASSUMES: Bounded model: up to four symbolic appends into a capacity-two ring (sequences stay far below the u32 wrap), symbolic masked labels and symbolic classes; unwind ten.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-ac --harness proof_audit_fifo_bounded; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(10)]
fn proof_audit_fifo_bounded() {
    let mut backing = [AuditRecord::default(); PROOF_RING_CAPACITY];
    let mut ring = AuditRing::new(&mut backing).unwrap();
    let mut classes: [AuditClass; PROOF_APPEND_COUNT] = [AuditClass::default(); PROOF_APPEND_COUNT];
    let mut subjects: [Label; PROOF_APPEND_COUNT] = [Label::default(); PROOF_APPEND_COUNT];
    let mut objects: [Label; PROOF_APPEND_COUNT] = [Label::default(); PROOF_APPEND_COUNT];
    let append_count: u8 = kani::any();
    kani::assume(append_count <= PROOF_APPEND_COUNT as u8);
    for index in 0..PROOF_APPEND_COUNT {
        if (index as u8) < append_count {
            let class = symbolic_class(kani::any());
            let subject = symbolic_label(kani::any(), kani::any());
            let object = symbolic_label(kani::any(), kani::any());
            classes[index] = class;
            subjects[index] = subject;
            objects[index] = object;
            ring.append(class, subject, object);
        }
    }
    let live = (append_count as usize).min(PROOF_RING_CAPACITY);
    assert_eq!(
        ring.len(),
        live,
        "occupancy disagrees with the clamped count"
    );
    let oldest = (append_count as usize).saturating_sub(PROOF_RING_CAPACITY);
    for drained in 0..live {
        let record = ring.drain().unwrap();
        let expected_index = oldest + drained;
        assert_eq!(
            record.class, classes[expected_index],
            "the drained class left append order"
        );
        assert_eq!(
            record.subject, subjects[expected_index],
            "the drained subject left append order"
        );
        assert_eq!(
            record.object, objects[expected_index],
            "the drained object left append order"
        );
        assert_eq!(
            record.sequence,
            FIRST_SEQUENCE + expected_index as u32,
            "the sequence left the monotone progression"
        );
    }
    assert_eq!(ring.len(), 0, "the drain left records behind");
    assert_eq!(
        ring.drain(),
        Err(AcError::AuditEmpty),
        "the exhausted ring did not fail closed"
    );
    ring.append(AuditClass::default(), Label::default(), Label::default());
    assert_eq!(
        ring.drain().unwrap().sequence,
        FIRST_SEQUENCE + append_count as u32,
        "the post-drain sequence regressed"
    );
}
