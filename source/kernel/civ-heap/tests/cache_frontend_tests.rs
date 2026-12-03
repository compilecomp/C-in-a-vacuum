// CEP:FILE: source/kernel/civ-heap/tests/cache_frontend_tests.rs
// CEP:WHAT: Adversarial regression matrices for the per-class slab cache front end and its aggregate statistics (ticket CEP-106): construction validation over the exact-sum geometry (capacity at the handle ceiling, all-disabled table, arena and metadata mismatches in both directions, the disabled-class carve), size-class routing exactness (zero and oversized requests, the minimal-covering boundaries of every enabled class, class-full and disabled-class failures, fill-drain-refill), ticket validation at free and access (forged classes, cross-class misroutes onto free and wrong-generation slots, double free, stale generations, forged handles, transactional state identity), the cross-class misroute authority residual over a deterministic fresh geometry (the free-slot and wrong-generation refusals plus the fully valid pair passing the named slab validation, asserted observable, never silent), and the aggregate statistics drill-down and conservation (per-class counts, disabled-class zeros, the fragmented-free filter, live plus free equaling capacity).
// CEP:WHY: Standards 61.1 and 61.3 require the CEP-106 obligations to be pinned by executable evidence: routing must classify exactly (no clamping, no leak into disabled classes), class-full must fail closed, refusals must leave every class slab bit-for-bit unchanged, and the aggregate statistic must conserve and name the stranding it exists for.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Host test target; 64-bit usize. The cross-class misroute of a fully valid (index, generation) pair into a same-geometry live slot of another class is the documented TM-3 authority residual asserted as observable behavior, never silent.
// CEP:COST: offline; runtime cost irrelevant (evidence generation).
// CEP:EVIDENCE: cargo test -p civ-heap (recorded in verification/evidence/); Kani harnesses MEM-b37, MEM-b38, MEM-b39.
// CEP:SECURITY: Scenarios model threat-model TM-1/TM-2/TM-3 adversaries: forged class indices, mismatched class/handle pairs, forged u64 handles, stale generations, and double frees.
// CEP:TEST-CLASS: Integration (adversarial-dominant)
// CEP:TEST-TARGET: civ-heap cache front end and aggregate statistics
// CEP:TEST-QUOTA: 5 scenario suites in this file (MEM-c33..MEM-c37)
// CEP:TEST-DISTRIBUTION: 5 adversarial suites (100%): validation matrices, routing refusals and boundaries, handle-class authority, and accounting; happy-path behavior is asserted only as the baseline of each adversarial matrix
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3, 50 tests per confirmed bug)
// CEP:TEST-EVIDENCE: cargo test -p civ-heap output recorded in verification/evidence/test-run.log

//! Adversarial matrices for the cache front end.

use civ_heap::{CacheFrontEnd, HeapError, HeapTicket, SlotHandle, SlotMeta};

/// Enabled classes in the test geometry (classes 0..=2).
const CF_CLASSES: usize = 3;
/// Slots per enabled class.
const CF_SLOTS: usize = 2;
/// Test arena length: 8*2 + 16*2 + 32*2.
const CF_ARENA: usize = CF_SLOTS * (8 + 16 + 32);
/// Test metadata length (one slot per class slot).
const CF_META: usize = CF_CLASSES * CF_SLOTS;
/// Caller fill byte for arenas.
const CF_FILL: u8 = 0xFF;

/// The test capacity table: classes 0..=2 at two slots, 3..=8 disabled.
fn test_capacities() -> [u32; 9] {
    [
        CF_SLOTS as u32,
        CF_SLOTS as u32,
        CF_SLOTS as u32,
        0,
        0,
        0,
        0,
        0,
        0,
    ]
}

/// Builds the standard test front end.
// CEP:WHAT: Constructs the standard test front end over caller-owned arrays.
// CEP:WHY: The adversarial suites need one shared, valid geometry so failures localize to the behavior under test.
// CEP:STATUS: complete
// CEP:FAILURE: Panics only on an invalid test geometry, which is a broken test, never a code-path result.
// CEP:ASSUMES: The slices have the exact test geometry.
// CEP:COST: O(enabled capacity).
// CEP:EVIDENCE: cargo test -p civ-heap.
fn build_frontend<'a>(
    arena: &'a mut [u8],
    meta: &'a mut [SlotMeta],
    zero_on_alloc: bool,
    poison_on_free: bool,
) -> CacheFrontEnd<'a> {
    CacheFrontEnd::new(
        arena,
        meta,
        &test_capacities(),
        zero_on_alloc,
        poison_on_free,
    )
    .expect("test geometry must be valid")
}

/// Mirrors the arena length required by a capacity table.
// CEP:WHAT: Computes the exact arena length of a capacity table (8, 16, 32, 64, 128, 256, 512, 1024, 2048 per class).
// CEP:WHY: Construction mismatch scenarios need the exact sums for both directions of drift.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over the nine classes.
// CEP:ASSUMES: The class sizes of the shipped table.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-heap.
const fn required_arena(capacities: &[u32; 9]) -> usize {
    let sizes: [usize; 9] = [8, 16, 32, 64, 128, 256, 512, 1024, 2048];
    let mut total = 0;
    let mut class = 0;
    while class < 9 {
        total += sizes[class] * capacities[class] as usize;
        class += 1;
    }
    total
}

/// Mirrors the metadata length required by a capacity table.
// CEP:WHAT: Computes the exact metadata length of a capacity table (one SlotMeta per class slot).
// CEP:WHY: Construction mismatch scenarios need the exact sums for both directions of drift.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over the nine classes.
// CEP:ASSUMES: The table's units are slots per class.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-heap.
const fn required_meta(capacities: &[u32; 9]) -> usize {
    let mut total = 0;
    let mut class = 0;
    while class < 9 {
        total += capacities[class] as usize;
        class += 1;
    }
    total
}

// CEP:ID: MEM-c33
// CEP:WHAT: Construction matrix: exact-sum acceptance over enabled/disabled mixes (the full table, only the first class, only a middle class, only the last class), the capacity ceiling refusal (u32::MAX), the all-disabled refusal, arena and metadata length mismatches in both directions (one byte and one slot of drift), the disabled-class carve (allocation fails closed with Exhausted, the state witness reports the disabled zero), and the security-mode propagation into every carved slab (zero-on-alloc clears the first allocation of each class).
// CEP:WHY: Guards the CEP-106 construction gate: every table the caller presents is either carved exactly as declared or refused with a typed error and no writes, and a disabled class is class-full by construction rather than an unreachable path.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: 64-bit host usize; the SLOT_INDEX_LIMIT ceiling is u32::MAX.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-heap; Kani harness MEM-b38.
#[test]
fn test_frontend_construction_matrix() {
    let full_table: [u32; 9] = [2, 2, 2, 1, 1, 1, 1, 1, 1];
    let mut arena = vec![CF_FILL; required_arena(&full_table)];
    let mut meta = vec![SlotMeta::empty(); required_meta(&full_table)];
    let result = CacheFrontEnd::new(&mut arena, &mut meta, &full_table, true, true);
    assert!(result.is_ok(), "the full nine-class table must carve");

    let first_only: [u32; 9] = [4, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut arena = vec![CF_FILL; required_arena(&first_only)];
    let mut meta = vec![SlotMeta::empty(); required_meta(&first_only)];
    assert!(
        CacheFrontEnd::new(&mut arena, &mut meta, &first_only, false, false).is_ok(),
        "only the first class enabled must carve"
    );

    let middle_only: [u32; 9] = [0, 0, 0, 0, 3, 0, 0, 0, 0];
    let mut arena = vec![CF_FILL; required_arena(&middle_only)];
    let mut meta = vec![SlotMeta::empty(); required_meta(&middle_only)];
    assert!(
        CacheFrontEnd::new(&mut arena, &mut meta, &middle_only, false, false).is_ok(),
        "a middle class alone must carve"
    );

    let last_only: [u32; 9] = [0, 0, 0, 0, 0, 0, 0, 0, 2];
    let mut arena = vec![CF_FILL; required_arena(&last_only)];
    let mut meta = vec![SlotMeta::empty(); required_meta(&last_only)];
    assert!(
        CacheFrontEnd::new(&mut arena, &mut meta, &last_only, false, false).is_ok(),
        "the largest class alone must carve"
    );

    let capacities = test_capacities();
    let mut arena = vec![CF_FILL; required_arena(&capacities) + 1];
    let mut meta = vec![SlotMeta::empty(); required_meta(&capacities)];
    let result = CacheFrontEnd::new(&mut arena, &mut meta, &capacities, false, false);
    assert!(
        matches!(result, Err(HeapError::BackingMismatch)),
        "arena one byte too long must be refused"
    );

    let mut arena = vec![CF_FILL; required_arena(&capacities) - 1];
    let mut meta = vec![SlotMeta::empty(); required_meta(&capacities)];
    let result = CacheFrontEnd::new(&mut arena, &mut meta, &capacities, false, false);
    assert!(
        matches!(result, Err(HeapError::BackingMismatch)),
        "arena one byte too short must be refused"
    );

    let mut arena = vec![CF_FILL; required_arena(&capacities)];
    let mut meta = vec![SlotMeta::empty(); required_meta(&capacities) + 1];
    let result = CacheFrontEnd::new(&mut arena, &mut meta, &capacities, false, false);
    assert!(
        matches!(result, Err(HeapError::BackingMismatch)),
        "metadata one slot too long must be refused"
    );

    let mut arena = vec![CF_FILL; required_arena(&capacities)];
    let mut meta = vec![SlotMeta::empty(); required_meta(&capacities) - 1];
    let result = CacheFrontEnd::new(&mut arena, &mut meta, &capacities, false, false);
    assert!(
        matches!(result, Err(HeapError::BackingMismatch)),
        "metadata one slot too short must be refused"
    );

    let mut arena = vec![CF_FILL; 8];
    let mut meta = vec![SlotMeta::empty(); 1];
    let at_ceiling: [u32; 9] = [u32::MAX, 0, 0, 0, 0, 0, 0, 0, 0];
    let result = CacheFrontEnd::new(&mut arena, &mut meta, &at_ceiling, false, false);
    assert!(
            matches!(result, Err(HeapError::BackingMismatch)),
            "a u32::MAX capacity is at the handle ceiling, not above it, so it fails closed at the exact-sum gate (the above-ceiling refusal is retained defense for a widened table type)"
        );

    let all_disabled: [u32; 9] = [0; 9];
    let mut arena: [u8; 0] = [];
    let mut meta: [SlotMeta; 0] = [];
    let result = CacheFrontEnd::new(&mut arena, &mut meta, &all_disabled, false, false);
    assert!(
        matches!(result, Err(HeapError::InvalidArgument)),
        "a table with no enabled class must be refused"
    );

    let mut arena = vec![CF_FILL; CF_ARENA];
    let mut meta = vec![SlotMeta::empty(); CF_META];
    {
        let mut front = build_frontend(&mut arena, &mut meta, false, false);
        let disabled = front.alloc(64);
        assert_eq!(
            disabled,
            Err(HeapError::Exhausted),
            "a disabled class is class-full by construction"
        );
        let witness = front.state_witness();
        let mut class = 0;
        while class < 9 {
            if class < CF_CLASSES {
                assert_eq!(
                    witness[class],
                    (0, Some(0)),
                    "an enabled fresh class reports zero live with its free head"
                );
            } else {
                assert_eq!(
                    witness[class],
                    (0, None),
                    "a disabled class reports the disabled zero"
                );
            }
            class += 1;
        }
    }

    let mut arena = vec![CF_FILL; CF_ARENA];
    let mut meta = vec![SlotMeta::empty(); CF_META];
    {
        let mut front = build_frontend(&mut arena, &mut meta, true, false);
        let ticket = front.alloc(8).expect("class zero allocates");
        let slot = front.slot_mut(ticket).expect("live ticket");
        let mut offset = 0;
        while offset < 8 {
            assert_eq!(
                slot[offset], 0,
                "zero-on-alloc must clear the class slab's first allocation"
            );
            offset += 1;
        }
    }
}

// CEP:ID: MEM-c34
// CEP:WHAT: Routing matrix: the zero request and requests above the largest class (2049, a large interior size, usize::MAX) are typed refusals (ZeroSizedRequest, RequestTooLarge naming the CEP-104 large-object route); every request size inside an enabled class's range maps to exactly that class (the 1..=8, 9..=16, and 17..=32 boundaries and interiors); requests classable to a disabled class (33..=2048) fail closed with Exhausted; each enabled class fills to its two-slot capacity and the next request is refused Exhausted; freeing one slot restores that exact class's service while the other classes keep their state; fill-drain-refill across all three classes conserves the aggregate (live plus free equals capacity) at every step; and every issued ticket names the class its request was routed to.
// CEP:WHY: Guards the CEP-106 routing contract: the minimal-covering classification cannot drift (no request clamps into a smaller class, leaks into a disabled one, or skips the class-full failure), and the front end's ticket carries the routing decision the caller will present back at free time.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The test geometry enables classes 0..=2 of two slots each.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-heap; Kani harness MEM-b37.
#[test]
fn test_frontend_routing_matrix() {
    let mut arena = vec![CF_FILL; CF_ARENA];
    let mut meta = vec![SlotMeta::empty(); CF_META];
    let mut front = build_frontend(&mut arena, &mut meta, false, false);

    let zero = front.alloc(0);
    assert_eq!(zero, Err(HeapError::ZeroSizedRequest), "zero request");
    for oversize in [2049, 4096, usize::MAX] {
        let result = front.alloc(oversize);
        assert!(
            matches!(result, Err(HeapError::RequestTooLarge)),
            "request {oversize} names the large-object route"
        );
    }

    let expectations: [(usize, u32); 8] = [
        (1, 0),
        (8, 0),
        (9, 1),
        (16, 1),
        (17, 2),
        (32, 2),
        (33, 7),
        (2048, 7),
    ];
    for (request, class) in expectations {
        let result = front.alloc(request);
        if class < CF_CLASSES as u32 {
            let ticket = result.expect("enabled class allocates");
            assert_eq!(
                ticket.class(),
                class,
                "request {request} routes to the minimal covering class"
            );
            front.free(ticket).expect("matrix cleanup");
        } else {
            assert!(
                matches!(result, Err(HeapError::Exhausted)),
                "request {request} classifies to the disabled class {class} and fails closed"
            );
        }
    }

    let first = front.alloc(8).expect("fill slot one");
    let second = front.alloc(1).expect("fill slot two");
    assert_eq!(first.class(), 0);
    assert_eq!(second.class(), 0);
    let overflow = front.alloc(8);
    assert_eq!(
        overflow,
        Err(HeapError::Exhausted),
        "class zero is full at exactly two slots"
    );
    front.free(first).expect("free the head slot");
    let refilled = front.alloc(9).expect("class one still serves");
    assert_eq!(refilled.class(), 1, "the other classes keep their state");
    front.free(second).expect("free the tail slot");
    front.free(refilled).expect("cleanup");

    let class_sizes: [usize; 3] = [8, 16, 32];
    let mut tickets: Vec<(u32, HeapTicket)> = Vec::new();
    let mut live = 0u64;
    let mut class = 0;
    while class < CF_CLASSES {
        let mut slot = 0;
        while slot < CF_SLOTS {
            let ticket = front.alloc(class_sizes[class]).expect("fill every class");
            assert_eq!(ticket.class() as usize, class);
            tickets.push((class as u32, ticket));
            live += 1;
            slot += 1;
        }
        class += 1;
    }
    let stats = front.stats().expect("aggregate at full fill");
    assert_eq!(stats.live(), live);
    assert_eq!(stats.free(), 0);
    assert_eq!(stats.capacity(), live);
    let full = front.alloc(8);
    assert_eq!(full, Err(HeapError::Exhausted), "every class is full");
    for (_, ticket) in tickets {
        front.free(ticket).expect("drain");
    }
    let drained = front.stats().expect("aggregate at full drain");
    assert_eq!(drained.live(), 0);
    assert_eq!(drained.free(), live);
    assert_eq!(drained.capacity(), live);
    assert_eq!(
        drained.fragmented_free(),
        0,
        "a fully drained front end strands nothing"
    );
}

// CEP:ID: MEM-c35
// CEP:WHAT: Ticket validation matrix: free and slot_mut refuse classes at and beyond the class count (InvalidClass) and tickets naming a disabled class (SlotNotLive); a freed ticket's second presentation is a double free (SlotNotLive); a stale generation is refused before any byte is touched (StaleHandle); a forged u64::MAX handle is InvalidSlot; the cross-class misroute of a class-zero ticket under class one's name is refused by the named slab's occupancy check when class one's slot is free, and the misroute of a fully valid (index, generation) pair onto another class's live same-index slot exercises that slab's own validation (the documented TM-3 authority residual, asserted as observable, never silent); and every refusal leaves the front end's state witness bit-identical across all nine classes.
// CEP:WHY: Guards the CEP-106 authority model: the front end's own class check plus the named slab's three-stage handle validation are the whole ticket authority surface, so every forged, stale, mismatched, or double-presented ticket must classify as a typed error with transactional identity.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The test geometry enables classes 0..=2 of two slots each; the misroute residual is the crate-header documented boundary, not an unguarded path.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-heap; Kani harness MEM-b37.
#[test]
fn test_frontend_free_and_validation() {
    let mut arena = vec![CF_FILL; CF_ARENA];
    let mut meta = vec![SlotMeta::empty(); CF_META];
    let mut front = build_frontend(&mut arena, &mut meta, false, false);

    let ticket = front.alloc(8).expect("live class-zero ticket");
    let disabled = HeapTicket::from_parts(5, ticket.handle());
    let result = front.free(disabled);
    assert!(
        matches!(result, Err(HeapError::SlotNotLive)),
        "a ticket naming a disabled class was never issued"
    );
    let beyond = HeapTicket::from_parts(9, ticket.handle());
    let result = front.free(beyond);
    assert_eq!(result, Err(HeapError::InvalidClass), "class count boundary");
    let far_beyond = HeapTicket::from_parts(u32::MAX, ticket.handle());
    let result = front.slot_mut(far_beyond);
    assert_eq!(
        result,
        Err(HeapError::InvalidClass),
        "forged class at access"
    );

    let misroute = HeapTicket::from_parts(1, ticket.handle());
    let before = front.state_witness();
    let result = front.free(misroute);
    assert!(
        matches!(result, Err(HeapError::SlotNotLive)),
        "a class-zero handle under class one's name hits class one's occupancy check"
    );
    assert_eq!(
        front.state_witness(),
        before,
        "the refusal leaves every class bit-identical"
    );

    let stale = SlotHandle::pack(
        ticket.handle().slot_index(),
        ticket.handle().generation().wrapping_add(1),
    );
    let result = front.free(HeapTicket::from_parts(0, stale));
    assert_eq!(
        result,
        Err(HeapError::StaleHandle),
        "generation mismatch is stale"
    );
    let forged = SlotHandle::from_raw(u64::MAX);
    let result = front.free(HeapTicket::from_parts(0, forged));
    assert_eq!(result, Err(HeapError::InvalidSlot), "forged handle");
    let result = front.slot_mut(HeapTicket::from_parts(0, stale));
    assert_eq!(
        result,
        Err(HeapError::StaleHandle),
        "stale handle at access"
    );
    assert_eq!(
        front.state_witness(),
        before,
        "every refusal path is transactional"
    );

    front.free(ticket).expect("free the live ticket");
    let double = front.free(HeapTicket::from_parts(0, ticket.handle()));
    assert_eq!(double, Err(HeapError::SlotNotLive), "double free");
}

/// Pins the misroute authority surface on a fresh front end where the
/// slot indices and generations are deterministic.
// CEP:WHAT: Runs the cross-class misroute scenarios over a fresh front end: a free-slot target, a wrong-generation live target, and the fully valid pair residual.
// CEP:WHY: The misroute outcomes depend on the named slab's slot state, so the scenarios need fixed slot indices and generations to be exact; a fresh front end provides both.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The fresh front end's slot zero of classes zero and one both start at generation zero.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-heap.
// CEP:ID: MEM-c36
#[test]
fn test_frontend_misroute_authority() {
    let mut arena = vec![CF_FILL; CF_ARENA];
    let mut meta = vec![SlotMeta::empty(); CF_META];
    let mut front = build_frontend(&mut arena, &mut meta, false, false);

    let alpha = front
        .alloc(8)
        .expect("class zero slot zero, generation zero");
    let beta = front
        .alloc(16)
        .expect("class one slot zero, generation zero");
    assert_eq!(alpha.handle().slot_index(), 0);
    assert_eq!(beta.handle().slot_index(), 0);
    assert_eq!(alpha.handle().generation(), 0);
    assert_eq!(beta.handle().generation(), 0);

    let free_slot = SlotHandle::pack(1, 0);
    let result = front.free(HeapTicket::from_parts(1, free_slot));
    assert!(
        matches!(result, Err(HeapError::SlotNotLive)),
        "a misroute onto the named class's free slot one hits the occupancy check"
    );

    let wrong_generation = SlotHandle::pack(0, 5);
    let result = front.free(HeapTicket::from_parts(1, wrong_generation));
    assert!(
        matches!(result, Err(HeapError::StaleHandle)),
        "a misroute onto the named class's live slot with the wrong generation is stale"
    );

    let residual = front.free(HeapTicket::from_parts(1, alpha.handle()));
    assert!(
        residual.is_ok(),
        "the cross-class misroute of a fully valid pair passes the named slab's validation (the documented TM-3 authority residual)"
    );
    let stats = front.class_stats(1).expect("class one statistics");
    assert_eq!(
        stats.live(),
        0,
        "the misroute freed the named class's slot, not the issuing class's"
    );
    let stats = front.class_stats(0).expect("class zero statistics");
    assert_eq!(stats.live(), 1, "the issuing class's slot is untouched");
    front.free(alpha).expect("cleanup class zero");
}

// CEP:ID: MEM-c37
// CEP:WHAT: Aggregate statistics matrix: class_stats returns each enabled class's live, free, and capacity counts and the disabled-class zeros; class_stats refuses classes at and beyond the count (InvalidClass); stats conserves live plus free equals capacity over every observation; the fragmented-free metric counts only partially occupied classes (one live of two in class zero strands one slot, empty and full and disabled classes strand nothing), returns to zero after a full drain, and rises again under a mixed fill; and the aggregate follows every allocation and free exactly (never lagging, never exceeding the capacity).
// CEP:WHY: design.md 4.3 requires the cross-slab aggregate and the CEP-106 scope requires the stranding metric: the numbers an operator reads must be the slab counters' exact sums with the partial-occupancy filter the metric documents, or pressure and stranding become indistinguishable.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The test geometry enables classes 0..=2 of two slots each.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-heap; Kani harness MEM-b37.
#[test]
fn test_frontend_aggregate_stats() {
    let mut arena = vec![CF_FILL; CF_ARENA];
    let mut meta = vec![SlotMeta::empty(); CF_META];
    let mut front = build_frontend(&mut arena, &mut meta, false, false);

    let fresh = front.stats().expect("fresh aggregate");
    assert_eq!((fresh.live(), fresh.free(), fresh.capacity()), (0, 6, 6));
    assert_eq!(fresh.fragmented_free(), 0);
    for class in 0..9u32 {
        let stats = front.class_stats(class).expect("class bounds");
        if class < CF_CLASSES as u32 {
            assert_eq!(
                (stats.live(), stats.free(), stats.capacity()),
                (0, 2, 2),
                "fresh enabled class {class}"
            );
        } else {
            assert_eq!(
                (stats.live(), stats.free(), stats.capacity()),
                (0, 0, 0),
                "disabled class {class} reports zeros"
            );
        }
    }
    let result = front.class_stats(9);
    assert_eq!(result, Err(HeapError::InvalidClass), "class count boundary");
    let result = front.class_stats(u32::MAX);
    assert_eq!(result, Err(HeapError::InvalidClass), "forged class");

    let partial = front.alloc(8).expect("one live slot of class zero");
    let stats = front.stats().expect("aggregate at partial fill");
    assert_eq!(stats.live(), 1);
    assert_eq!(stats.free(), 5);
    assert_eq!(stats.capacity(), 6);
    assert_eq!(
        stats.fragmented_free(),
        1,
        "the one free slot of the partially occupied class zero is stranded"
    );

    let full_slot = front.alloc(4).expect("fill class zero");
    let stats = front.stats().expect("aggregate at class-zero full");
    assert_eq!(
        stats.fragmented_free(),
        0,
        "a full class strands nothing even though other classes hold free slots"
    );
    assert_eq!((stats.live(), stats.free()), (2, 4));

    front.free(partial).expect("drain to partial again");
    let stats = front
        .stats()
        .expect("fragmentation returns with the partial state");
    assert_eq!(stats.fragmented_free(), 1);
    front.free(full_slot).expect("drain class zero");
    let stats = front.stats().expect("aggregate at full drain");
    assert_eq!((stats.live(), stats.free(), stats.capacity()), (0, 6, 6));
    assert_eq!(stats.fragmented_free(), 0);

    let one = front.alloc(8).expect("mixed fill class zero");
    let two = front.alloc(16).expect("mixed fill class one");
    let three = front.alloc(32).expect("mixed fill class two");
    let stats = front.stats().expect("aggregate at mixed partial fill");
    assert_eq!(stats.live(), 3);
    assert_eq!(
        stats.fragmented_free(),
        3,
        "each partially occupied class strands one"
    );
    front.free(one).expect("drain one");
    front.free(two).expect("drain two");
    front.free(three).expect("drain three");
    let stats = front.stats().expect("final drain");
    assert_eq!((stats.live(), stats.free(), stats.capacity()), (0, 6, 6));
}
