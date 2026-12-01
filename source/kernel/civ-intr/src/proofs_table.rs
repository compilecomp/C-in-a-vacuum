// CEP:FILE: source/kernel/civ-intr/src/proofs_table.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the table-backed interrupt model: line-identifier fail-closed resolution with generation invalidation after unregister, and deferred-drain FIFO exactness with transactional capacity exhaustion.
// CEP:WHY: design.md 3.6 identifier safety and deferred work are the table's mandatory properties; standards 54.1 (FV prime law) requires mechanical discharge against the shipped source, not review comments. The line-local harnesses (vector uniqueness, nesting bound, storm totality) live in proofs.rs under the same bounds discipline.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: two line slots and two deferred ring slots, u32 generations, concrete nonzero tokens and masks, one unregister; symbolic inputs span the full u64 identifier and work-token spaces; per-harness unwind bounds are declared on every harness. Bounds are recorded in verification/proof-registry.json; properties beyond the bounds are covered by the fail-closed runtime checks plus the adversarial unit matrix, and that gap is the declared FV-1 refinement note.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-intr --harness <name> per harness; logs in verification/evidence/kani/; status per verification/proof-registry.json.
// CEP:SECURITY: Harnesses model the adversarial caller with kani::any over the full u64 identifier and work spaces.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0
// CEP:FV-SCRIPT: cargo kani -p civ-intr --harness <name>
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact shipped source (no abstract model). Bounded: two line slots, two deferred slots, one unregister, and symbolic work tokens; the u32 generation residual (2^32 unregisters alias a generation-zero identifier) is the declared FV-1 gap, recorded in the crate docs and mitigated by the same residual contract as the process table.
// CEP:FV-AXIOMS: none
//! Kani proof harnesses for the table-backed interrupt model.
//!
//! Every harness runs against the same source the kernel ships; there is
//! no separate abstract model to drift out of sync. Bounds are declared
//! per harness and registered in verification/proof-registry.json.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::deferred::DeferredItem;
use crate::error::IntrError;
use crate::line::{LineConfig, RaiseOutcome};
use crate::table::{IrqTable, LineEntry, LineId};
use crate::vector::{VectorAllocator, RESERVED_LOW, VECTOR_WORDS};

/// Line slots in every harness.
const PROOF_SLOTS: usize = 2;

/// Deferred ring slots in every harness.
const PROOF_DEFERRED: usize = 2;

/// Concrete nonzero handler token.
const PROOF_TOKEN: u64 = 1;

/// Concrete nonzero affinity mask.
const PROOF_AFFINITY: u64 = 1;

/// Concrete work token for deferred items.
const PROOF_WORK: u64 = 1;

/// The vector the second registration claims at the shipped constants.
const PROOF_SECOND_VECTOR: u8 = RESERVED_LOW + 1;

/// The first sink index.
const SINK_FIRST: usize = 0;

/// The second sink index.
const SINK_SECOND: usize = 1;

/// Harness: after two registrations and one unregister, any u64 line
/// identifier either resolves to one of the live identifiers or fails
/// closed with the typed classification; the retired identifier never
/// resolves through any operation; the slot-reuse successor is a
/// distinct identifier on the same slot.
///
/// Model bound: two slots, two deferred slots, one unregister, symbolic
/// forged identifier over the full u64 space.
// CEP:ID: CS-b34
// CEP:WHAT: Proves fail-closed identifier resolution, the generation-bump invalidation after unregister, and the distinctness of the slot-reuse successor.
// CEP:WHY: design.md 3.6 line release must close the identifier: a stale identifier that resolves would dispatch a released line's vector, and a forged identifier that panics would be a kernel-entry remote fault.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-intr --harness proof_line_id_fail_closed; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(16)]
fn proof_line_id_fail_closed() {
    let mut entries = [LineEntry::empty(); PROOF_SLOTS];
    let mut deferred = [DeferredItem::empty(); PROOF_DEFERRED];
    let mut bitmap = [0; VECTOR_WORDS];
    let mut vectors = VectorAllocator::new(&mut bitmap);
    let mut table = IrqTable::new(&mut entries, &mut deferred, &mut vectors).unwrap();
    let survivor = table
        .register(LineConfig {
            vector: None,
            handler_token: PROOF_TOKEN,
            affinity: PROOF_AFFINITY,
            deferred: false,
        })
        .unwrap();
    let retired = table
        .register(LineConfig {
            vector: None,
            handler_token: PROOF_TOKEN,
            affinity: PROOF_AFFINITY,
            deferred: false,
        })
        .unwrap();
    let released = table.unregister(retired).unwrap();
    assert_eq!(
        released, PROOF_SECOND_VECTOR,
        "the released vector is the retired line's claim"
    );
    assert!(
        table.lookup(retired).is_err(),
        "the retired identifier never resolves"
    );
    assert!(table.raise(retired, PROOF_WORK).is_err());
    assert!(table.set_affinity(retired, PROOF_AFFINITY).is_err());
    assert!(table.mask(retired).is_err());
    assert!(table.enable(retired).is_err());
    assert!(table.enter_nesting(retired).is_err());
    let successor = table
        .register(LineConfig {
            vector: None,
            handler_token: PROOF_TOKEN,
            affinity: PROOF_AFFINITY,
            deferred: false,
        })
        .unwrap();
    assert_ne!(
        successor.as_raw(),
        retired.as_raw(),
        "the successor is a distinct identifier"
    );
    assert_eq!(
        successor.slot_index(),
        retired.slot_index(),
        "the successor reuses the retired slot"
    );
    let forged = LineId::from_raw(kani::any());
    match table.lookup(forged) {
        Ok(stats) => {
            assert!(
                forged == survivor || forged == successor,
                "only the live identifiers resolve"
            );
            assert_eq!(stats.handler_token, PROOF_TOKEN);
            assert_eq!(stats.affinity, PROOF_AFFINITY);
        }
        Err(IntrError::LineIdInvalid)
        | Err(IntrError::LineIdEmpty)
        | Err(IntrError::StaleLineId) => {
            assert!(
                forged != survivor && forged != successor,
                "a live identifier never fails"
            );
        }
        Err(other) => panic!("unexpected error class: {other:?}"),
    }
    assert!(table.lookup(retired).is_err());
}

/// Harness: deferred raises enqueue in order, the capacity exhaustion
/// refuses the whole raise transactionally (the accounting and the ring
/// are unchanged), and the drain returns exactly the enqueued items in
/// FIFO order with their line identifiers and work tokens.
///
/// Model bound: two deferred slots, two enqueued items, one refused
/// raise, symbolic work tokens.
// CEP:ID: CS-b36
// CEP:WHAT: Proves deferred FIFO exactness, transactional capacity exhaustion, and item fidelity (identifier and work token) through the table's raise and drain paths.
// CEP:WHY: design.md 3.6 deferred interrupt work must be bounded and order-preserving: a reordered or duplicated bottom half breaks device protocols, and a silently dropped event hides device state changes.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-intr --harness proof_deferred_drain_fifo; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(16)]
fn proof_deferred_drain_fifo() {
    let mut entries = [LineEntry::empty(); PROOF_SLOTS];
    let mut deferred = [DeferredItem::empty(); PROOF_DEFERRED];
    let mut bitmap = [0; VECTOR_WORDS];
    let mut vectors = VectorAllocator::new(&mut bitmap);
    let mut table = IrqTable::new(&mut entries, &mut deferred, &mut vectors).unwrap();
    let line = table
        .register(LineConfig {
            vector: None,
            handler_token: PROOF_TOKEN,
            affinity: PROOF_AFFINITY,
            deferred: true,
        })
        .unwrap();
    table.enable(line).unwrap();
    let first: u64 = kani::any();
    let second: u64 = kani::any();
    assert_eq!(table.raise(line, first).unwrap(), RaiseOutcome::Delivered);
    assert_eq!(table.raise(line, second).unwrap(), RaiseOutcome::Delivered);
    assert_eq!(table.deferred_len(), PROOF_DEFERRED);
    let before = table.lookup(line).unwrap();
    let overflow = table.raise(line, kani::any());
    assert_eq!(overflow, Err(IntrError::DeferredFull));
    let after = table.lookup(line).unwrap();
    assert_eq!(
        after.events_total, before.events_total,
        "the refused raise is transactional"
    );
    assert_eq!(after.window_events, before.window_events);
    assert_eq!(table.deferred_len(), PROOF_DEFERRED);
    let mut sink = [DeferredItem::empty(); PROOF_DEFERRED];
    let taken = table.drain_deferred(&mut sink);
    assert_eq!(
        taken, PROOF_DEFERRED,
        "the drain takes exactly the live items"
    );
    assert_eq!(
        sink[SINK_FIRST].line, line,
        "the first item carries the line"
    );
    assert_eq!(
        sink[SINK_FIRST].work, first,
        "the first item carries the first token"
    );
    assert_eq!(
        sink[SINK_SECOND].line, line,
        "the second item carries the line"
    );
    assert_eq!(
        sink[SINK_SECOND].work, second,
        "the second item carries the second token"
    );
    assert_eq!(table.deferred_len(), 0, "the ring is empty after the drain");
}
