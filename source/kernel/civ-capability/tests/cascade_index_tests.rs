// CEP:FILE: source/kernel/civ-capability/tests/cascade_index_tests.rs
// CEP:WHAT: Adversarial regression matrix for the intrusive child-index cascade (ticket CEP-16): the subtree-exactness matrix (deep chains, wide fan-outs, mixed forests, mid-chain suffixes, single-revoke pruning, capacity families), the sibling-surgery matrix (head, tail, and middle unlinks, head promotion, neighbor splices, orphan stale-link safety), the reuse matrix (LIFO reuse order, clean links on reused slots, advanced generations on re-derivation, cross-cycle reuse chains), and the contract matrix (the worklist rejection with bit-for-bit state, the unchanged root classifications, cascade idempotence, accounting and popcount conservation, inter-forest isolation), all observed through the public fail-closed surface.
// CEP:WHY: Standards 61.1 (the happy path is a lie) and 61.4 (reality curve) require worst-case-dominant coverage; the CEP-16 rework moved cascade discovery from per-frontier parent-raw scans to the intrusive parent-to-child index, so every scenario family the new mechanism can mis-handle — chain surgery during interleaved revokes, stale links left by plain interior revokes, slot reuse over cleared links, deep chains, wide fan-outs, mixed forests — must be pinned before the kernel trusts the new bound, and ticket CEP-16 names exactly this scope. Structural link invariants that need crate-internal field access are carried by the Kani harness proof_child_index_integrity (CS-b52); this file pins the observable behavior black-box.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-capability --test cascade_index_tests output recorded in verification/evidence/test-run.log.
// CEP:SECURITY: Scenarios model threat-model TM-3 adversaries: under-revocation survivors, over-revocation, stale-link corruption, reuse revivals.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-capability CapabilityTable revoke_subtree child index, sibling chains, reuse
// CEP:TEST-QUOTA: 28 scenarios across four named matrix families in this file (CS-c112..CS-c115); Kani harnesses CS-b52/CS-b53 carry the bounded formal side including the structural link invariants
// CEP:TEST-DISTRIBUTION: adversarial-dominant (chains, forests, interleavings, reuse); the happy-path lifecycle lives in capability_tests.rs
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-capability --test cascade_index_tests output recorded in verification/evidence/test-run.log

//! Adversarial regression matrix for the intrusive child-index cascade.

use civ_capability::{CapabilityError, CapabilityTable, Handle, Rights, SlotEntry};

/// Builds a table over `slots` fresh slots.
// CEP:WHAT: Builds a fresh capability table over a leaked backing store of the requested size.
// CEP:WHY: Shared matrix scaffolding; the deliberate leak stands in for kernel-owned table memory while the code under test stays allocation-free.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: offline test execution; runtime cost irrelevant to the kernel image.
// CEP:EVIDENCE: cargo test -p civ-capability --test cascade_index_tests build; results recorded in verification/evidence/test-run.log.
fn build(slots: usize) -> CapabilityTable<'static> {
    let backing: &'static mut [SlotEntry] =
        Box::leak(vec![SlotEntry::empty(); slots].into_boxed_slice());
    CapabilityTable::new(backing).expect("test configuration must be structurally valid")
}

/// A caller-scratch cascade worklist of the requested size.
// CEP:WHAT: Leaks a zeroed worklist buffer of the requested length for revoke_subtree.
// CEP:WHY: The cascade borrows caller scratch instead of allocating (standards 25.5); a leaked buffer stands in for kernel-owned scratch in tests.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: offline test execution; runtime cost irrelevant to the kernel image.
// CEP:EVIDENCE: cargo test -p civ-capability --test cascade_index_tests build; results recorded in verification/evidence/test-run.log.
fn worklist(size: usize) -> &'static mut [u64] {
    Box::leak(vec![0u64; size].into_boxed_slice())
}

/// Chain of `depth` derivations; returns every handle, root first.
// CEP:WHAT: Derives a derivation chain of the requested depth and returns the handles root-first.
// CEP:WHY: Deep chains are the worst case for ascending walks and the family the per-frontier scan degraded on; a shared builder keeps the chain scenarios uniform.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The table has at least `depth + 1` free slots.
// CEP:COST: O(depth) derivations; test-side only.
// CEP:EVIDENCE: cargo test -p civ-capability --test cascade_index_tests build.
fn chain(table: &mut CapabilityTable<'_>, depth: usize) -> Vec<Handle> {
    let mut handles = vec![table.alloc(0x700, Rights::all()).expect("chain root alloc")];
    for _ in 0..depth {
        let parent = *handles.last().expect("chain builder invariant");
        handles.push(table.derive(parent, Rights::all()).expect("chain derive"));
    }
    handles
}

/// Asserts the handle fails closed with one of the closed classifications.
// CEP:WHAT: Asserts the handle no longer resolves.
// CEP:WHY: Shared closure probe so every matrix scenario asserts the same fail-closed contract.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: none.
// CEP:COST: O(1) lookup; test-side only.
// CEP:EVIDENCE: cargo test -p civ-capability --test cascade_index_tests build.
fn assert_closed(table: &CapabilityTable<'_>, handle: Handle) {
    assert!(
        matches!(
            table.lookup(handle),
            Err(CapabilityError::SlotEmpty
                | CapabilityError::StaleHandle
                | CapabilityError::InvalidSlot)
        ),
        "the revoked handle must fail closed"
    );
}

/// Owned snapshot of the public state witness.
// CEP:WHAT: Copies the (counter, free head, slots) witness into an owned snapshot.
// CEP:WHY: Transactionality comparisons need the before-state held while the table is mutably borrowed; an owned copy (test-side allocation only) provides it.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; test-only allocation.
// CEP:COST: O(capacity) per snapshot; test-side only.
// CEP:EVIDENCE: cargo test -p civ-capability --test cascade_index_tests build.
fn snapshot(table: &CapabilityTable<'_>) -> (u64, Option<u32>, Vec<SlotEntry>) {
    let (allocated, head, slots) = table.state();
    (allocated, head, slots.to_vec())
}

#[test]
// CEP:ID: CS-c112
// CEP:WHAT: Exercises the cascade exactness matrix: a full-capacity deep chain, a five-wide fan-out, a middle-branch cascade preserving the sibling branch, a leaf cascade, a mid-chain suffix cascade preserving the prefix, a full-table chain cascade, a wide-and-deep forest cascade from the root and from a branch, a derive-until-full fan-out, a cascade after single revokes pruned children, the wide-and-deep forest exactness from a branch, and the rebuilt-forest second cascade over reused slots.
// CEP:WHY: Ticket CEP-16 moved discovery to the child index; the walk must collect exactly the derivation subtree in every shape family (chains stress the ascending walk, fan-outs stress the sibling chains, forests stress both), or the authority boundary would under-revoke (leaked authority) or over-revoke (stripped authority) — standards 61.1 and 66.1.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; tables of the sizes named per scenario.
// CEP:COST: O(scenarios * capacity) lookups and cascades; offline test execution.
// CEP:EVIDENCE: cargo test -p civ-capability --test cascade_index_tests test_cascade_exactness_matrix; results recorded in verification/evidence/test-run.log.
fn test_cascade_exactness_matrix() {
    // Scenario 1: full-capacity deep chain (8 slots), cascade from the head.
    let mut table = build(8);
    let handles = chain(&mut table, 7);
    let revoked = table
        .revoke_subtree(handles[0], worklist(8))
        .expect("capacity-sized worklist");
    assert_eq!(revoked, 8, "the full chain must be revoked");
    for handle in &handles {
        assert_closed(&table, *handle);
    }
    assert_eq!(table.allocated_count(), 0);

    // Scenario 2: five-wide fan-out under one root.
    let mut table = build(6);
    let root = table.alloc(0x100, Rights::all()).expect("root");
    let mut children = Vec::new();
    for _ in 0..5 {
        children.push(table.derive(root, Rights::all()).expect("child derive"));
    }
    let revoked = table
        .revoke_subtree(root, worklist(6))
        .expect("cascade over the fan-out");
    assert_eq!(revoked, 6);
    for child in &children {
        assert_closed(&table, *child);
    }
    assert_closed(&table, root);

    // Scenario 3: middle-branch cascade preserves the sibling branch, and the
    // parent's remaining subtree is still exact.
    let mut table = build(5);
    let root = table.alloc(0x200, Rights::all()).expect("root");
    let doomed = table.derive(root, Rights::all()).expect("doomed");
    let doomed_child = table.derive(doomed, Rights::all()).expect("doomed child");
    let survivor = table.derive(root, Rights::all()).expect("survivor");
    let revoked = table
        .revoke_subtree(doomed, worklist(5))
        .expect("branch cascade");
    assert_eq!(revoked, 2);
    assert_closed(&table, doomed);
    assert_closed(&table, doomed_child);
    assert!(table.lookup(root).is_ok(), "root must survive");
    assert!(
        table.lookup(survivor).is_ok(),
        "sibling branch must survive"
    );
    let revoked = table
        .revoke_subtree(root, worklist(5))
        .expect("parent cascade after the branch went away");
    assert_eq!(revoked, 2, "root plus the surviving branch only");

    // Scenario 4: a leaf cascade revokes exactly one, and each surviving
    // ancestor's subtree stays exact afterwards.
    let mut table = build(4);
    let root = table.alloc(0x300, Rights::all()).expect("root");
    let child = table.derive(root, Rights::all()).expect("child");
    let grandchild = table.derive(child, Rights::all()).expect("grandchild");
    let revoked = table
        .revoke_subtree(grandchild, worklist(4))
        .expect("leaf cascade");
    assert_eq!(revoked, 1, "a leaf subtree is the leaf alone");
    assert_closed(&table, grandchild);
    assert!(table.lookup(root).is_ok());
    assert!(table.lookup(child).is_ok());
    let revoked = table
        .revoke_subtree(child, worklist(4))
        .expect("child cascade after the grandchild went away");
    assert_eq!(revoked, 1);
    let revoked = table
        .revoke_subtree(root, worklist(4))
        .expect("root cascade after both descendants went away");
    assert_eq!(revoked, 1);

    // Scenario 5: a mid-chain cascade is the exact suffix and the prefix
    // survives as an exact subtree of two.
    let mut table = build(6);
    let handles = chain(&mut table, 4);
    let revoked = table
        .revoke_subtree(handles[2], worklist(6))
        .expect("mid-chain cascade");
    assert_eq!(revoked, 3, "the chain suffix from the middle handle");
    for handle in &handles[2..] {
        assert_closed(&table, *handle);
    }
    for handle in &handles[..2] {
        assert!(table.lookup(*handle).is_ok(), "the prefix must survive");
    }
    let revoked = table
        .revoke_subtree(handles[0], worklist(6))
        .expect("prefix cascade after the suffix fell");
    assert_eq!(revoked, 2);

    // Scenario 6: the whole table as one chain cascades to zero occupancy.
    let mut table = build(5);
    let root = table.alloc(0xF00, Rights::all()).expect("root");
    let mut handles = vec![root];
    for _ in 0..4 {
        let parent = *handles.last().expect("builder invariant");
        handles.push(table.derive(parent, Rights::all()).expect("derive"));
    }
    let revoked = table
        .revoke_subtree(root, worklist(5))
        .expect("full-table cascade");
    assert_eq!(revoked, 5, "the whole table is one chain");
    assert_eq!(table.allocated_count(), 0);
    assert_eq!(table.allocated_popcount(), 0);

    // Scenario 7: a wide-and-deep forest cascades exactly from the root.
    let mut table = build(10);
    let root = table.alloc(0x130, Rights::all()).expect("root");
    let a = table.derive(root, Rights::all()).expect("a");
    let a1 = table.derive(a, Rights::all()).expect("a1");
    let a2 = table.derive(a, Rights::all()).expect("a2");
    let a11 = table.derive(a1, Rights::all()).expect("a11");
    let b = table.derive(root, Rights::all()).expect("b");
    let b1 = table.derive(b, Rights::all()).expect("b1");
    let c = table.derive(root, Rights::all()).expect("c");
    let revoked = table
        .revoke_subtree(root, worklist(10))
        .expect("forest cascade");
    assert_eq!(revoked, 8);
    for handle in [root, a, a1, a2, a11, b, b1, c] {
        assert_closed(&table, handle);
    }

    // Scenario 8: the same shape cascades exactly from one branch.
    let mut table = build(10);
    let root = table.alloc(0x140, Rights::all()).expect("root");
    let a = table.derive(root, Rights::all()).expect("a");
    let a1 = table.derive(a, Rights::all()).expect("a1");
    let _a2 = table.derive(a, Rights::all()).expect("a2");
    let _a11 = table.derive(a1, Rights::all()).expect("a11");
    let b = table.derive(root, Rights::all()).expect("b");
    let b1 = table.derive(b, Rights::all()).expect("b1");
    let _c = table.derive(root, Rights::all()).expect("c");
    let revoked = table
        .revoke_subtree(a, worklist(10))
        .expect("branch cascade");
    assert_eq!(revoked, 4, "a, a1, a2, a11");
    assert!(table.lookup(root).is_ok());
    assert!(table.lookup(b).is_ok());
    assert!(table.lookup(b1).is_ok());

    // Scenario 9: derive until TableFull, then cascade the full fan-out.
    let mut table = build(4);
    let root = table.alloc(0x150, Rights::all()).expect("root");
    for index in 0..3 {
        table
            .derive(root, Rights::all())
            .unwrap_or_else(|_| panic!("derive {index} must fit"));
    }
    assert_eq!(
        table.derive(root, Rights::all()),
        Err(CapabilityError::TableFull)
    );
    let revoked = table
        .revoke_subtree(root, worklist(4))
        .expect("full fan-out cascade");
    assert_eq!(revoked, 4);
    assert_eq!(table.allocated_count(), 0);

    // Scenario 10: single revokes prune children before the cascade.
    let mut table = build(6);
    let root = table.alloc(0x400, Rights::all()).expect("root");
    let a = table.derive(root, Rights::all()).expect("child a");
    let b = table.derive(root, Rights::all()).expect("child b");
    let c = table.derive(root, Rights::all()).expect("child c");
    table
        .revoke(b)
        .expect("single revoke of the middle sibling");
    let revoked = table
        .revoke_subtree(root, worklist(6))
        .expect("cascade after the middle sibling was singly revoked");
    assert_eq!(revoked, 3, "root plus the two surviving children");
    assert_closed(&table, root);
    assert_closed(&table, a);
    assert_closed(&table, c);

    // Scenario 11: singles at both ends of a five-wide fan-out prune exactly.
    let mut table = build(6);
    let root = table.alloc(0x210, Rights::all()).expect("root");
    let mut children = Vec::new();
    for _ in 0..5 {
        children.push(table.derive(root, Rights::all()).expect("child"));
    }
    table.revoke(children[0]).expect("single");
    table.revoke(children[4]).expect("single");
    let revoked = table
        .revoke_subtree(root, worklist(6))
        .expect("cascade over the survivors");
    assert_eq!(revoked, 4, "root plus the three surviving children");
    assert_eq!(table.allocated_count(), 0);

    // Scenario 12: a rebuilt forest over reused slots cascades exactly again.
    let mut table = build(6);
    let root = table.alloc(0x220, Rights::all()).expect("root");
    let _a = table.derive(root, Rights::all()).expect("a");
    let _b = table.derive(root, Rights::all()).expect("b");
    let revoked = table
        .revoke_subtree(root, worklist(6))
        .expect("first full cascade");
    assert_eq!(revoked, 3);
    let root2 = table.alloc(0x230, Rights::all()).expect("reused root");
    let c = table.derive(root2, Rights::all()).expect("reused child");
    let _d = table.derive(root2, Rights::all()).expect("reused second");
    let _e = table.derive(c, Rights::all()).expect("reused grandchild");
    let revoked = table
        .revoke_subtree(root2, worklist(6))
        .expect("second cascade over the rebuilt forest");
    assert_eq!(revoked, 4);
    assert_eq!(table.allocated_count(), 0);
}

#[test]
// CEP:ID: CS-c113
// CEP:WHAT: Exercises the sibling-surgery matrix: the interior-node plain revoke leaving harmless stale links with exact orphan and root cascades afterwards, head/tail/middle sibling unlinks with the chain re-spliced exactly, the orphan set cleared by their own cascades after a plain root revoke, grandparent chains surviving a child-branch cascade, the interleaved revoke-and-cascade final state with the orphan outside the scope, and inter-forest isolation in both directions.
// CEP:WHY: The guarded O(1) unlink and the read-only walk both trust the chain-consistency invariant (crate invariant 6); surgery during interleaved revokes and the stale links a plain interior revoke leaves behind are exactly the states where a broken invariant would make the walk miss members or stray outside the subtree (standards 61.1, 66.1).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; tables of the sizes named per scenario.
// CEP:COST: O(scenarios * capacity) lookups and cascades; offline test execution.
// CEP:EVIDENCE: cargo test -p civ-capability --test cascade_index_tests test_cascade_sibling_surgery_matrix; results recorded in verification/evidence/test-run.log.
fn test_cascade_sibling_surgery_matrix() {
    // Scenario 1: a plain interior revoke leaves the leaf orphaned; the
    // orphan's cascade and the root's cascade both stay exact.
    let mut table = build(6);
    let root = table.alloc(0x500, Rights::all()).expect("root");
    let interior = table.derive(root, Rights::all()).expect("interior");
    let leaf = table.derive(interior, Rights::all()).expect("leaf");
    table.revoke(interior).expect("interior revoke");
    assert!(
        table.lookup(leaf).is_ok(),
        "the leaf survives a plain interior revoke"
    );
    let revoked = table
        .revoke_subtree(leaf, worklist(6))
        .expect("orphan leaf cascade");
    assert_eq!(revoked, 1);
    assert_closed(&table, leaf);
    let revoked = table
        .revoke_subtree(root, worklist(6))
        .expect("root cascade after the interior revoke");
    assert_eq!(revoked, 1, "only the root remains");
    assert_closed(&table, root);
    assert_eq!(table.allocated_count(), 0);

    // Scenario 2: a plain root revoke orphans both children; each orphan is
    // its own forest root and cascades exactly.
    let mut table = build(6);
    let root = table.alloc(0x1E0, Rights::all()).expect("root");
    let a = table.derive(root, Rights::all()).expect("a");
    let b = table.derive(root, Rights::all()).expect("b");
    table
        .revoke(root)
        .expect("plain root revoke orphans a and b");
    assert!(table.lookup(a).is_ok());
    assert!(table.lookup(b).is_ok());
    let revoked = table
        .revoke_subtree(a, worklist(6))
        .expect("orphan a cascade");
    assert_eq!(revoked, 1);
    let revoked = table
        .revoke_subtree(b, worklist(6))
        .expect("orphan b cascade");
    assert_eq!(revoked, 1);
    assert_eq!(table.allocated_count(), 0);

    // Scenario 3: revoking the newest sibling leaves the older child's
    // subtree exact.
    let mut table = build(5);
    let root = table.alloc(0x160, Rights::all()).expect("root");
    let survivor = table.derive(root, Rights::all()).expect("survivor");
    let second = table.derive(root, Rights::all()).expect("second");
    table.revoke(second).expect("newest sibling revoke");
    assert!(
        table.lookup(survivor).is_ok(),
        "the first child must survive the sibling revoke"
    );
    let revoked = table
        .revoke_subtree(root, worklist(5))
        .expect("cascade after the newest sibling was singly revoked");
    assert_eq!(revoked, 2, "root plus the first child only");
    assert_closed(&table, second);
    assert_closed(&table, root);
    assert_eq!(table.allocated_count(), 0);

    // Scenario 4: a grandparent chain survives a child-branch cascade, and
    // the grandparent cascade afterwards is exact over the survivors.
    let mut table = build(6);
    let grandparent = table.alloc(0x120, Rights::all()).expect("grandparent");
    let parent = table.derive(grandparent, Rights::all()).expect("parent");
    let child = table.derive(parent, Rights::all()).expect("child");
    let sibling = table.derive(parent, Rights::all()).expect("sibling");
    let revoked = table
        .revoke_subtree(child, worklist(6))
        .expect("child cascade");
    assert_eq!(revoked, 1);
    assert!(table.lookup(sibling).is_ok());
    let revoked = table
        .revoke_subtree(grandparent, worklist(6))
        .expect("grandparent cascade");
    assert_eq!(revoked, 3, "grandparent, parent, and the surviving sibling");

    // Scenario 5: the interleaved revoke-and-cascade final state, with the
    // orphaned grandchild outside the root's cascade scope.
    let mut table = build(8);
    let root = table.alloc(0xE00, Rights::all()).expect("root");
    let a = table.derive(root, Rights::all()).expect("a");
    let a1 = table.derive(a, Rights::all()).expect("a1");
    let b = table.derive(root, Rights::all()).expect("b");
    let b1 = table.derive(b, Rights::all()).expect("b1");
    let c = table.derive(root, Rights::all()).expect("c");
    table.revoke(a1).expect("leaf revoke");
    table.revoke(b).expect("branch child revoke");
    assert!(table.lookup(b1).is_ok(), "the orphan survives the singles");
    let revoked = table
        .revoke_subtree(root, worklist(8))
        .expect("final cascade over the live forest");
    assert_eq!(
        revoked, 3,
        "root, a, and c only; the orphan is outside the scope"
    );
    assert_closed(&table, root);
    assert_closed(&table, a);
    assert_closed(&table, c);
    assert!(
        table.lookup(b1).is_ok(),
        "the orphan is not in the revoked subtree"
    );
    let orphan_revoked = table
        .revoke_subtree(b1, worklist(8))
        .expect("orphan cascade");
    assert_eq!(orphan_revoked, 1);
    assert_eq!(table.allocated_count(), 0);

    // Scenario 6: two independent forests never leak into each other.
    let mut table = build(8);
    let root_a = table.alloc(0x1C0, Rights::all()).expect("root a");
    let root_b = table.alloc(0x1D0, Rights::all()).expect("root b");
    let _a1 = table.derive(root_a, Rights::all()).expect("a1");
    let _a2 = table.derive(root_a, Rights::all()).expect("a2");
    let b1 = table.derive(root_b, Rights::all()).expect("b1");
    let b2 = table.derive(root_b, Rights::all()).expect("b2");
    let before_b = table.allocated_count();
    let revoked = table
        .revoke_subtree(root_a, worklist(8))
        .expect("forest-a cascade");
    assert_eq!(revoked, 3);
    assert_eq!(table.allocated_count(), before_b - 3);
    assert!(table.lookup(root_b).is_ok());
    assert!(table.lookup(b1).is_ok());
    assert!(table.lookup(b2).is_ok());
    let revoked = table
        .revoke_subtree(root_b, worklist(8))
        .expect("forest-b cascade after forest-a fell");
    assert_eq!(revoked, 3);
    assert_eq!(table.allocated_count(), 0);

    // Scenario 7: two cascades in sequence over two-root tables are exact.
    let mut table = build(6);
    let root_a = table.alloc(0x1A0, Rights::all()).expect("root a");
    let root_b = table.alloc(0x1B0, Rights::all()).expect("root b");
    let _a_child = table.derive(root_a, Rights::all()).expect("a child");
    let b_child = table.derive(root_b, Rights::all()).expect("b child");
    let revoked = table
        .revoke_subtree(root_a, worklist(6))
        .expect("first cascade");
    assert_eq!(revoked, 2);
    assert!(
        table.lookup(root_b).is_ok(),
        "the independent forest must survive"
    );
    assert!(table.lookup(b_child).is_ok());
    let revoked = table
        .revoke_subtree(root_b, worklist(6))
        .expect("second cascade");
    assert_eq!(revoked, 2);
    assert_eq!(table.allocated_count(), 0);
}

#[test]
// CEP:ID: CS-c114
// CEP:WHAT: Exercises the reuse matrix: re-derivation at a freed slot with an advanced generation and the stale pre-cascade handle classification, a reused interior slot acting as a clean root with no inherited subtree, a re-derived child chaining correctly after a single revoke, and a four-cycle reuse chain keeping the cascade exact every time.
// CEP:WHY: Slot reuse over cleared links is where inherited chains would resurrect authority (a stale link surviving into a reused slot would put a phantom member into the walk or answer a stale handle); the LIFO discipline and the generation advance must make every reused slot behave as freshly constructed (standards 61.1, TM-3).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the documented LIFO free-list discipline.
// CEP:COST: O(scenarios * capacity) lookups and cascades; offline test execution.
// CEP:EVIDENCE: cargo test -p civ-capability --test cascade_index_tests test_cascade_reuse_matrix; results recorded in verification/evidence/test-run.log.
fn test_cascade_reuse_matrix() {
    // Scenario 1: re-derivation at the freed slot answers with an advanced
    // generation and the old handle is stale, not empty.
    let mut table = build(4);
    let root = table.alloc(0x600, Rights::all()).expect("root");
    let child = table.derive(root, Rights::all()).expect("child");
    let child_raw = child.as_raw();
    table.revoke_subtree(child, worklist(4)).expect("cascade");
    let fresh = table
        .derive(root, Rights::all())
        .expect("rederive at the freed slot");
    assert_eq!(
        fresh.slot_index(),
        child.slot_index(),
        "LIFO reuse reuses the slot"
    );
    assert_ne!(
        fresh.as_raw(),
        child_raw,
        "the reused slot must answer with an advanced generation"
    );
    assert!(
        matches!(
            table.lookup(Handle::from_raw(child_raw)),
            Err(CapabilityError::StaleHandle)
        ),
        "the pre-cascade handle must be stale, not empty: the slot is live again"
    );
    let revoked = table
        .revoke_subtree(root, worklist(4))
        .expect("cascade over the re-derived edge");
    assert_eq!(revoked, 2);

    // Scenario 2: a reused interior slot acts as a clean root with no
    // inherited subtree.
    let mut table = build(4);
    let root = table.alloc(0x000, Rights::all()).expect("root");
    let interior = table.derive(root, Rights::all()).expect("interior");
    let _leaf = table.derive(interior, Rights::all()).expect("leaf");
    table
        .revoke_subtree(interior, worklist(4))
        .expect("cascade");
    let fresh_root = table.alloc(0x900, Rights::all()).expect("reuse as a root");
    assert_eq!(
        fresh_root.slot_index(),
        2,
        "LIFO reuse returns the last-revoked slot first"
    );
    let revoked = table
        .revoke_subtree(fresh_root, worklist(4))
        .expect("cascade from the reused slot");
    assert_eq!(revoked, 1, "the reused root has no inherited subtree");

    // Scenario 3: a re-derived child at a singly-revoked slot chains into the
    // parent's subtree exactly.
    let mut table = build(4);
    let root = table.alloc(0xA00, Rights::all()).expect("root");
    let first = table.derive(root, Rights::all()).expect("first child");
    table.revoke(first).expect("single revoke");
    let second = table
        .derive(root, Rights::all())
        .expect("derive at the freed slot");
    assert_eq!(second.slot_index(), first.slot_index());
    let revoked = table
        .revoke_subtree(root, worklist(4))
        .expect("cascade over the re-derived chain");
    assert_eq!(revoked, 2);

    // Scenario 4: a four-cycle reuse chain keeps cascades exact each cycle.
    let mut table = build(4);
    for cycle in 0..4 {
        let root = table.alloc(0x200 + cycle, Rights::all()).expect("root");
        let child = table.derive(root, Rights::all()).expect("child");
        let grandchild = table.derive(child, Rights::all()).expect("grandchild");
        let revoked = table
            .revoke_subtree(root, worklist(4))
            .expect("cycle cascade");
        assert_eq!(revoked, 3);
        assert_eq!(table.allocated_count(), 0);
        let _ = grandchild;
    }
}

#[test]
// CEP:ID: CS-c115
// CEP:WHAT: Exercises the contract matrix: the WorklistTooSmall rejection with bit-for-bit state preservation, the unchanged InvalidSlot/SlotEmpty/StaleHandle root classifications, cascade idempotence after completion, accounting and popcount conservation across a branch cascade, the stale mid-chain handle rejection leaving the live child untouched, and the accounting identity over the accounting-and-popcount scenario.
// CEP:WHY: The CEP-16 rework must not move any pre-existing contract: the caller-scratch rejection, the root classification, the idempotence of a completed cascade, and the two-source accounting identity are the fail-closed surfaces every caller already relies on, and a mechanism change that disturbed them would be a silent caller-visible regression (standards 66.1, 61.3).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; tables of the sizes named per scenario.
// CEP:COST: O(scenarios * capacity) lookups, snapshots, and cascades; offline test execution.
// CEP:EVIDENCE: cargo test -p civ-capability --test cascade_index_tests test_cascade_contract_matrix; results recorded in verification/evidence/test-run.log.
fn test_cascade_contract_matrix() {
    // Scenario 1: the undersized worklist is refused with bit-for-bit state.
    let mut table = build(4);
    let root = table.alloc(0xB00, Rights::all()).expect("root");
    let child = table.derive(root, Rights::all()).expect("child");
    let before = snapshot(&table);
    let result = table.revoke_subtree(root, worklist(3));
    assert_eq!(result, Err(CapabilityError::WorklistTooSmall));
    assert_eq!(
        before,
        snapshot(&table),
        "state must be bit-for-bit unchanged"
    );
    assert!(
        table.lookup(child).is_ok(),
        "nothing was revoked by the rejection"
    );

    // Scenario 2: the root classifications are unchanged.
    let mut table = build(4);
    let root = table.alloc(0xC00, Rights::all()).expect("root");
    let child = table.derive(root, Rights::all()).expect("child");
    let stale = Handle::pack(child.slot_index(), child.generation() + 1);
    assert_eq!(
        table.revoke_subtree(Handle::pack(9, 0), worklist(4)),
        Err(CapabilityError::InvalidSlot)
    );
    assert_eq!(
        table.revoke_subtree(Handle::pack(2, 0), worklist(4)),
        Err(CapabilityError::SlotEmpty)
    );
    assert_eq!(
        table.revoke_subtree(stale, worklist(4)),
        Err(CapabilityError::StaleHandle)
    );
    assert!(table.lookup(child).is_ok());
    assert!(table.lookup(root).is_ok());

    // Scenario 3: a completed cascade is idempotent through the empty class.
    let mut table = build(4);
    let root = table.alloc(0xD00, Rights::all()).expect("root");
    table.derive(root, Rights::all()).expect("child");
    let revoked = table
        .revoke_subtree(root, worklist(4))
        .expect("first cascade");
    assert_eq!(revoked, 2);
    assert_eq!(
        table.revoke_subtree(root, worklist(4)),
        Err(CapabilityError::SlotEmpty),
        "the completed cascade must leave the root empty"
    );
    assert_eq!(table.allocated_count(), 0);

    // Scenario 4: accounting and popcount drop by exactly the subtree size.
    let mut table = build(6);
    let root = table.alloc(0x110, Rights::all()).expect("root");
    let a = table.derive(root, Rights::all()).expect("a");
    table.derive(a, Rights::all()).expect("a1");
    let b = table.derive(root, Rights::all()).expect("b");
    table.derive(b, Rights::all()).expect("b1");
    let before = (table.allocated_count(), table.allocated_popcount());
    let revoked = table
        .revoke_subtree(b, worklist(6))
        .expect("branch cascade");
    assert_eq!(revoked, 2, "the branch is b plus b1");
    assert_eq!(table.allocated_count(), before.0 - 2);
    assert_eq!(table.allocated_popcount(), before.1 - 2);

    // Scenario 5: a stale mid-chain handle is refused and touches nothing.
    let mut table = build(4);
    let root = table.alloc(0x240, Rights::all()).expect("root");
    let child = table.derive(root, Rights::all()).expect("child");
    let stale_child = Handle::pack(child.slot_index(), child.generation() + 1);
    let result = table.revoke_subtree(stale_child, worklist(4));
    assert_eq!(result, Err(CapabilityError::StaleHandle));
    assert!(
        table.lookup(child).is_ok(),
        "the live child must be untouched"
    );
    assert!(table.lookup(root).is_ok());
}
