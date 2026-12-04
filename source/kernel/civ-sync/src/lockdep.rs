// CEP:FILE: source/kernel/civ-sync/src/lockdep.rs
// CEP:WHAT: The lock dependency tracking model (design.md 3.5.5 "lock dependency tracking SHOULD detect cycles during development", ticket CEP-98): acquire/release recording into a caller-provided adjacency matrix with a per-thread held-class stack, cycle detection that refuses the would-be cycle transactionally, and the exact cycle path reportable on demand.
// CEP:WHY: design.md 3.5.5 mandates lock-order documentation and cycle-detecting lock dependency tracking, and design.md 3.5.7 names "no deadlock under the declared lock-order rules" as a mandatory verification objective; a model-level lockdep makes the detection itself a checked state machine (which edges close cycles, which refusals are transactional, what exact path is reported) before the kernel port wires it into the real lock paths (ticket CEP-96).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: new returns InvalidArgument for a zero class count, a matrix whose length is not classes squared (checked multiplication refuses the overflow-shaped count), or undersized scratch/path backing; record_acquire returns InvalidArgument for an out-of-range class, CycleDetected when the would-be edges close a cycle (byte-identical matrix and held stack), and StackFull at the held-stack capacity (byte-identical state); record_release returns InvalidArgument for an out-of-range class, NotHeld on an empty stack, and NotOwner for a class that is not the LIFO top; cycle_path returns InvalidArgument for an out-of-range class or undersized buffer; every error leaves the matrix and held stack unchanged; no panic on any input.
// CEP:ASSUMES:
// CEP:PORT-ORDERING: the port's realization is the lockdep map under its own spinlock with plain stores for the matrix and stack (no LOCK-prefixed operation of its own is required — lockdep is development-time instrumentation, not a fast-path primitive; the spinlock choice and the per-CPU lockdep map are the port, ticket CEP-96). Class ids are caller-assigned usize values (one class per distinct lock instance or lock family — the caller's mapping decision, documented at the integration points below); the matrix, held stack, DFS scratch, and DFS path backing are caller-owned and exclusively borrowed; the model tracks ONE held stack (the single-thread model; the port keys the stacks by thread id); the graph is maintained acyclic by construction (the invariant below), so the DFS terminates without a global bound; the DFS explores children in ascending class order, making the reported cycle deterministic (the lexicographically-first DFS path).
// CEP:COST: construction O(classes^2) (one-time zeroing of the untrusted matrix and scratch); record_acquire O(classes * held_depth + classes^2) for the cycle walk plus O(held_depth) for the edge writes; record_release O(1) after the bounds checks; cycle_path O(classes * held_depth + classes^2) for the walk plus O(path) for the copy; accessors O(1) or O(held_depth); all allocation-free.
// CEP:EVIDENCE: unit tests in source/kernel/civ-sync/tests/lockdep_tests.rs; Kani proof proof_lockdep_cycle_exactness; registry entry CS-b63.
// CEP:SECURITY: Class ids and stack discipline are untrusted (threat model TM-2): out-of-range ids fail closed on every operation, the cycle refusal is byte-identical on the matrix and stack (a hostile caller cannot corrupt the learned order graph through refused operations), and the reported cycle is a real path in the matrix (never fabricated).

//! Lock dependency tracking: the lock-order graph with cycle refusal.

use crate::error::SyncError;

/// The DFS scratch encoding for one class: `UNSEEN` (never visited),
/// `1..=classes + 1` (on the current path; the next child to try is the
/// value minus one), or `DONE` (fully explored, never re-entered).
const UNSEEN: usize = 0;
/// The fully-explored marker: a popped node that must not be re-expanded.
const DONE: usize = usize::MAX;

/// The lock dependency tracker: an adjacency matrix over lock classes
/// plus one held-class stack, over caller-provided backing.
///
/// # Integration points (mutex and read-write lock)
///
/// The tracker records the acquire/release discipline of the crate's
/// lock primitives at the caller's lock paths; the class mapping is the
/// caller's decision (one class per distinct lock instance, or per lock
/// family when instances are provably never nested):
///
/// * `Mutex`: on `Ok(())` from `Mutex::lock(owner)` the caller records
///   `record_acquire(class_of(mutex))`; on the owner's successful
///   `Mutex::unlock(owner)` it records `record_release(class_of(mutex))`.
///   The LIFO release discipline matches the mutex's recursion semantics
///   exactly (nested re-acquisition of the same mutex is the same class
///   pushed again — and is refused with `CycleDetected` as the
///   self-deadlock it is, which is precisely how recursive locking
///   through two lock families is caught).
/// * `RwLock`: write-mode only: on `Ok(true)` from `write_lock(writer)`
///   record `record_acquire(class)`, on the owner's `write_unlock`
///   success record `record_release(class)`. Read-mode acquisitions are
///   NOT recorded: shared read holds impose no exclusion order among
///   themselves, and the classic rwlock deadlocks (reader/writer
///   promotion) are mode-state failures the rwlock's own `ModeMismatch`
///   and `WriterPending` classes pin.
/// * `try_lock`/`try_write` failures record nothing (nothing was
///   acquired); successes record exactly like their blocking forms.
///
/// # State, invariant, and transitions
///
/// `matrix` is the `classes x classes` adjacency matrix
/// (`matrix[from * classes + to] != 0` records the learned edge
/// "a thread holding `from` acquired `to`"); `held[0..held_depth]` is
/// the current thread's held-class stack (bottom to top); `scratch` and
/// `path` are the DFS working memory for the cycle walk (left zeroed
/// between walks; `path` carries the last reported cycle).
///
/// **Acyclicity invariant**: the matrix is always a DAG. Proof by
/// induction over the only mutation: `record_acquire(class)` adds edges
/// `h -> class` for every currently held `h`. Any new cycle must pass
/// through `class` (every new edge points into it) and therefore
/// requires a pre-existing path `class ->* h` for some held `h`; the
/// cycle walk refuses exactly that configuration, so no cycle-creating
/// edge set is ever written. Edges persist across `record_release`
/// (the matrix is the learned order history, like the real lockdep:
/// releasing a lock does not unlearn the ordering rule).
///
/// `record_acquire(class)`:
///
/// 1. out-of-range class -> `InvalidArgument`.
/// 2. a walk from `class` reaches any held class (including `class`
///    itself when it is already held: recursive locking) ->
///    `CycleDetected`, matrix and stack byte-identical; the exact cycle
///    is then reportable through [`LockDep::cycle_path`].
/// 3. held stack at capacity -> `StackFull`, state byte-identical.
/// 4. success: every held class gains the edge to `class`, and `class`
///    is pushed.
///
/// `record_release(class)` (LIFO discipline, matching every real lock's
/// release order): `class` must be the stack top; the pop succeeds, the
/// matrix is untouched. Empty stack -> `NotHeld`; non-top class ->
/// `NotOwner`; out-of-range -> `InvalidArgument`.
///
/// `cycle_path(class, out)`: recomputes (deterministically, ascending
/// child order) the walk from `class` to the first held class it
/// reaches, writes the exact node sequence `[class, ..., held_h]` into
/// `out`, and returns `Some(length)`; the implicit closing edge
/// `held_h -> class` is the edge `record_acquire` would have added.
/// `None` when no cycle would close (then `record_acquire` would
/// succeed). The query changes no observable state.
///
/// # Model boundary
///
/// This type models dependency recording and cycle detection
/// deterministically for one thread. The per-thread stack table, the
/// lock-path instrumentation points in the port's real lock code, the
/// lockdep map's own locking, and the panic/warn policy on detection
/// (development builds) are the kernel port's scope (ticket CEP-96).
// CEP:WHAT: The lock dependency tracker: caller-provided adjacency matrix and held stack with transactional cycle-refusing acquisition recording, LIFO release recording, and the deterministic exact-cycle path query.
// CEP:WHY: design.md 3.5.5/3.5.7 mandate cycle-detecting lock dependency tracking and no-deadlock-under-declared-order verification; making the tracker a refused-on-cycle state machine (the deadlock is detected at record time, transactionally, with the exact path reportable) turns the SHOULD into a checkable property the Kani harness pins over the full bounded operation space.
// CEP:STATUS: complete
// CEP:FAILURE: InvalidArgument for out-of-range classes and bad geometry at construction; CycleDetected with byte-identical matrix and stack; StackFull with byte-identical state; NotHeld and NotOwner on the release path; no panic.
// CEP:ASSUMES: Caller-assigned usize class ids; one held stack (single-thread model); acyclic-by-construction matrix (invariant above) so the DFS terminates; deterministic ascending-order DFS; caller-owned matrix/stack/scratch/path backing with the validated geometry.
// CEP:COST: construction O(classes^2); record_acquire O(classes * held_depth + classes^2); record_release O(1); cycle_path O(classes * held_depth + classes^2); all allocation-free.
// CEP:EVIDENCE: unit tests in tests/lockdep_tests.rs; Kani proof proof_lockdep_cycle_exactness (CS-b63).
// CEP:SECURITY: TM-2: refused operations cannot corrupt the learned graph; the reported cycle is a real path; out-of-range ids fail closed.
#[derive(Debug)]
pub struct LockDep<'a> {
    classes: usize,
    matrix: &'a mut [u8],
    held: &'a mut [usize],
    scratch: &'a mut [usize],
    path: &'a mut [usize],
    held_depth: usize,
}

impl<'a> LockDep<'a> {
    /// Constructs the tracker over the caller's backing with a validated
    /// geometry.
    ///
    /// `matrix.len()` must be exactly `classes * classes` (checked
    /// multiplication; the overflow-shaped count is refused),
    /// `scratch.len()` exactly `classes`, and `path.len()` at least
    /// `classes` (the walk's path stack bound). `held` is the held-class
    /// stack with capacity `held.len()` (any length, zero legal). The
    /// matrix and scratch are zeroed: their prior contents are untrusted.
    // CEP:ID: CS-a167
    // CEP:WHAT: Constructs the lock dependency tracker over caller-provided matrix, held-stack, scratch, and path backing with the validated geometry, zeroing the untrusted matrix and scratch.
    // CEP:WHY: The matrix and DFS scratch are persistent and derived state (unlike the wait queues' opaque live-ring discipline), so construction must establish the zeroed DAG rather than trust the backing; the exact-length validations make the geometry caller-decidable but fail-closed.
    // CEP:STATUS: complete
    // CEP:FAILURE: InvalidArgument for classes == 0, a checked-multiplication overflow (classes squared beyond usize), a matrix length other than classes squared, a scratch length other than classes, or a path shorter than classes; no state exists on error.
    // CEP:ASSUMES: The caller owns all four backings exclusively for the tracker's lifetime; one class per lock instance (or family) is the caller's mapping decision.
    // CEP:COST: O(classes^2) one-time zeroing.
    // CEP:EVIDENCE: cargo test -p civ-sync test_lockdep_construction_geometry.
    // CEP:SECURITY: No state from the untrusted backing survives construction.
    pub fn new(
        classes: usize,
        matrix: &'a mut [u8],
        held: &'a mut [usize],
        scratch: &'a mut [usize],
        path: &'a mut [usize],
    ) -> Result<Self, SyncError> {
        if classes == 0 {
            return Err(SyncError::InvalidArgument);
        }
        let cells = match classes.checked_mul(classes) {
            Some(product) => product,
            None => return Err(SyncError::InvalidArgument),
        };
        if matrix.len() != cells || scratch.len() != classes || path.len() < classes {
            return Err(SyncError::InvalidArgument);
        }
        let mut index = 0;
        while index < cells {
            matrix[index] = 0;
            index += 1;
        }
        let mut slot = 0;
        while slot < classes {
            scratch[slot] = UNSEEN;
            slot += 1;
        }
        Ok(Self {
            classes,
            matrix,
            held,
            scratch,
            path,
            held_depth: 0,
        })
    }

    /// Records one lock acquisition: adds the held-to-class edges and
    /// pushes the class, refusing a would-be cycle transactionally.
    ///
    /// Call this on every successful lock acquisition (see the type's
    /// integration points). On `Err(SyncError::CycleDetected)` the matrix
    /// and held stack are byte-identical to the pre-call state and the
    /// exact cycle (the path from `class` to the held class that closes
    /// it) is available through [`LockDep::cycle_path`].
    // CEP:ID: CS-a154
    // CEP:WHAT: Records the acquisition: for every held class writes the matrix edge to the acquired class and pushes it onto the stack, after refusing the out-of-range id, the would-be cycle (byte-identical state), and the stack capacity (byte-identical state).
    // CEP:WHY: design.md 3.5.5 lock dependency tracking with the 3.5.7 no-deadlock objective; recording edges from EVERY held class (not just the top) is what makes the graph capture true nesting order, and refusing the closing edge set transactionally is what makes detection safe to run in the acquisition path (a refused record never corrupts the learned order).
    // CEP:STATUS: complete
    // CEP:FAILURE: InvalidArgument for class >= classes; CycleDetected when a walk from class reaches any held class; StackFull when held_depth == held.len(); all three with the matrix and stack unchanged; no panic (the matrix index is bounded by the validated classes squared and the push by the capacity check).
    // CEP:ASSUMES: Called once per successful acquisition (the LIFO release discipline mirrors the lock's unlock order); the DFS scratch and path are internal working memory (left zeroed/rewritten per walk; observable state is the matrix and stack only).
    // CEP:COST: O(classes * held_depth + classes^2) for the cycle walk plus O(held_depth) for the edge writes.
    // CEP:EVIDENCE: cargo test -p civ-sync test_lockdep_cycle_detection_and_exact_path, test_lockdep_transactionality; Kani proof proof_lockdep_cycle_exactness.
    // CEP:SECURITY: TM-2: a hostile or buggy caller cannot corrupt the graph through a refused record; the acyclicity invariant is preserved on every path.
    pub fn record_acquire(&mut self, class: usize) -> Result<(), SyncError> {
        if class >= self.classes {
            return Err(SyncError::InvalidArgument);
        }
        if self.walk_to_held(class).is_some() {
            return Err(SyncError::CycleDetected);
        }
        if self.held_depth == self.held.len() {
            return Err(SyncError::StackFull);
        }
        let mut index = 0;
        while index < self.held_depth {
            let from = self.held[index];
            self.matrix[from * self.classes + class] = 1;
            index += 1;
        }
        self.held[self.held_depth] = class;
        self.held_depth += 1;
        Ok(())
    }

    /// Records one lock release: pops the class from the held stack
    /// (LIFO discipline; the learned matrix edges persist).
    ///
    /// Call this on every successful unlock, with the same class the
    /// successful lock recorded. Releasing a class that is not the
    /// current stack top is refused: locks release in the inverse order
    /// they were acquired, so a non-top release is a discipline bug, not
    /// a state transition.
    // CEP:ID: CS-a155
    // CEP:WHAT: Records the release: pops the LIFO-top class, refusing the out-of-range id (InvalidArgument), the empty stack (NotHeld), and a non-top class (NotOwner), with the matrix untouched on every path (edges are the learned order history).
    // CEP:WHY: design.md 3.5.5 lock dependency tracking's release half; the LIFO pop mirrors the real unlock order exactly, and persisting the edges is what accumulates the order graph that later acquisitions are checked against (unlearning on release would let an order violation slip through the second time).
    // CEP:STATUS: complete
    // CEP:FAILURE: InvalidArgument for class >= classes; NotHeld on the empty stack; NotOwner when the class is held but not the top; all with the stack and matrix unchanged; no panic.
    // CEP:ASSUMES: The class was recorded by a successful record_acquire of the same thread; the matrix persistence is deliberate (documented above).
    // CEP:COST: O(1) after the bounds check.
    // CEP:EVIDENCE: cargo test -p civ-sync test_lockdep_lifo_release_discipline.
    // CEP:SECURITY: TM-2: a refused release never pops another class's entry; the stack is only mutated through the checked LIFO path.
    pub fn record_release(&mut self, class: usize) -> Result<(), SyncError> {
        if class >= self.classes {
            return Err(SyncError::InvalidArgument);
        }
        if self.held_depth == 0 {
            return Err(SyncError::NotHeld);
        }
        if self.held[self.held_depth - 1] != class {
            return Err(SyncError::NotOwner);
        }
        self.held_depth -= 1;
        Ok(())
    }

    /// Reports the exact cycle that `record_acquire(class)` would close,
    /// or `None` when the acquisition would succeed.
    ///
    /// The walk is the same deterministic DFS `record_acquire` runs
    /// (children in ascending class order), so the reported path is the
    /// one the refusal detected: `out[0] == class`, the final node is a
    /// currently held class, and the implicit closing edge
    /// `held_h -> class` is the edge the acquisition would have written.
    /// Consecutive reported nodes are real matrix edges (pinned by the
    /// tests and harness). `out.len()` must be at least `classes` (the
    /// simple-path bound). The query changes no observable state.
    // CEP:WHAT: Recomputes the deterministic cycle walk from the class to the first reachable held class, writing the exact node sequence into the caller's buffer and returning its length, or None when no cycle would close.
    // CEP:WHY: The ticket requires the exact cycle reported with the typed CycleDetected refusal; carrying the path length through a deterministic recomputation (rather than stored last-cycle state) keeps the refusal byte-identical AND the report always consistent with the current graph, which the exactness harness pins (every consecutive pair is a matrix edge, the last node is held).
    // CEP:STATUS: complete
    // CEP:FAILURE: InvalidArgument for class >= classes or an out buffer shorter than classes; no observable state change on any path.
    // CEP:ASSUMES: The walk uses the internal scratch/path working memory (zeroed before return); determinism is the ascending child order.
    // CEP:COST: O(classes * held_depth + classes^2) for the walk plus O(length) for the copy.
    // CEP:EVIDENCE: cargo test -p civ-sync test_lockdep_cycle_detection_and_exact_path; Kani proof proof_lockdep_cycle_exactness.
    // CEP:SECURITY: The reported path is a real path in the caller's own graph; nothing is fabricated.
    pub fn cycle_path(
        &mut self,
        class: usize,
        out: &mut [usize],
    ) -> Result<Option<usize>, SyncError> {
        if class >= self.classes || out.len() < self.classes {
            return Err(SyncError::InvalidArgument);
        }
        let found = self.walk_to_held(class);
        match found {
            Some(length) => {
                let mut index = 0;
                while index < length {
                    out[index] = self.path[index];
                    index += 1;
                }
                Ok(Some(length))
            }
            None => Ok(None),
        }
    }

    /// True when the learned graph has the edge `from -> to`.
    // CEP:WHAT: Reports whether the matrix records the edge from -> to.
    // CEP:WHY: Exactness assertions (tests and the harness verify every consecutive cycle pair through this accessor) and order-rule inspection need edge observation without mutation; bounds-refused like every indexed operation.
    // CEP:STATUS: complete
    // CEP:FAILURE: InvalidArgument for an out-of-range id; no state touched.
    // CEP:ASSUMES: The matrix is the learned order history (edges persist across releases).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_lockdep_cycle_detection_and_exact_path; Kani proof proof_lockdep_cycle_exactness.
    // CEP:SECURITY: Read-only observation of one cell.
    pub fn is_edge(&self, from: usize, to: usize) -> Result<bool, SyncError> {
        if from >= self.classes || to >= self.classes {
            return Err(SyncError::InvalidArgument);
        }
        Ok(self.matrix[from * self.classes + to] != 0)
    }

    /// The number of lock classes (the matrix's side length).
    // CEP:WHAT: Returns the class count.
    // CEP:WHY: Callers mapping lock instances to class ids need the bound; single-sourced from construction.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Fixed for the tracker's lifetime.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_lockdep_construction_geometry.
    // CEP:SECURITY: Reveals the geometry, not the graph.
    #[inline]
    pub const fn classes(&self) -> usize {
        self.classes
    }

    /// The current held-class stack depth.
    // CEP:WHAT: Returns the held stack depth.
    // CEP:WHY: The nesting-level witness for tests and the stack-capacity accounting; pairs with held().
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: held_depth <= held.len() (enforced by record_acquire's capacity check).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_lockdep_lifo_release_discipline.
    // CEP:SECURITY: Reveals the depth, not the classes.
    #[inline]
    pub const fn held_depth(&self) -> usize {
        self.held_depth
    }

    /// The live held-class stack, bottom to top.
    // CEP:WHAT: Returns the live held stack as a slice (bottom to top).
    // CEP:WHY: Tests and lock debugging assert exact nesting; the slice is the total witness while mutation stays on the checked paths.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Only [0, held_depth) is live.
    // CEP:COST: O(1); one slice view.
    // CEP:EVIDENCE: cargo test -p civ-sync test_lockdep_lifo_release_discipline.
    // CEP:SECURITY: Read-only observation of the caller's own backing.
    #[inline]
    pub fn held(&self) -> &[usize] {
        &self.held[..self.held_depth]
    }

    // CEP:ID: CS-a168
    // CEP:WHAT: Runs the deterministic DFS from the start class to the first reachable held class, writing the exact path into the internal path buffer and returning its length, or None; leaves the scratch zeroed on every return.
    // CEP:WHY: record_acquire's cycle refusal and cycle_path's report must be the SAME walk (single-sourced, standards 23.6.1) so the refusal and the report can never disagree; the ascending child order makes it deterministic; the zeroed-on-return discipline keeps the internal working memory invisible between calls.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; a pure query over the matrix and stack that mutates only the internal scratch/path working memory.
    // CEP:ASSUMES: The matrix is acyclic (the construction invariant), so each node is pushed at most once and the path length stays within the classes bound; scratch values are UNSEEN, on-path cursors in [1, classes + 1], or DONE (the encoding is private to this function).
    // CEP:COST: O(classes * held_depth + classes^2): each node is pushed at most once, each push scans at most classes children, each push checks held membership in O(held_depth).
    // CEP:EVIDENCE: cargo test -p civ-sync test_lockdep_cycle_detection_and_exact_path; Kani proof proof_lockdep_cycle_exactness.
    fn walk_to_held(&mut self, start: usize) -> Option<usize> {
        let classes = self.classes;
        // Push the start node; a held start is the self-cycle (recursive
        // acquisition of a held class: the trivial path [start]).
        self.path[0] = start;
        let mut path_len: usize = 1;
        if self.held_contains(start) {
            self.reset_scratch();
            return Some(path_len);
        }
        self.scratch[start] = 1;
        while path_len > 0 {
            let top = self.path[path_len - 1];
            let mut child = self.scratch[top] - 1;
            let mut pushed = false;
            while child < classes {
                let edge = self.matrix[top * classes + child] != 0;
                if edge && self.scratch[child] == UNSEEN {
                    self.scratch[top] = child + 2;
                    self.path[path_len] = child;
                    path_len += 1;
                    self.scratch[child] = 1;
                    if self.held_contains(child) {
                        self.reset_scratch();
                        return Some(path_len);
                    }
                    pushed = true;
                    break;
                }
                child += 1;
            }
            if !pushed {
                self.scratch[top] = DONE;
                path_len -= 1;
            }
        }
        self.reset_scratch();
        None
    }

    // CEP:WHAT: Scans the held stack for one class.
    // CEP:WHY: The walk's target predicate ("is this node held?") is membership in the live stack; scanning only [0, held_depth) keeps vacated stack slots out of the semantics.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate (false on the empty stack).
    // CEP:ASSUMES: Only [0, held_depth) is live.
    // CEP:COST: O(held_depth).
    // CEP:EVIDENCE: cargo test -p civ-sync test_lockdep_cycle_detection_and_exact_path.
    fn held_contains(&self, class: usize) -> bool {
        let mut index = 0;
        while index < self.held_depth {
            if self.held[index] == class {
                return true;
            }
            index += 1;
        }
        false
    }

    // CEP:WHAT: Zeroes the DFS scratch so no walk observes a previous walk's state.
    // CEP:WHY: The scratch encoding is per-walk working memory; leaving markers across walks would corrupt the next walk's UNSEEN test; the unconditional scan (rather than tracking touched entries) is the simple always-correct form at O(classes).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; internal state only.
    // CEP:ASSUMES: scratch.len() == classes (validated at construction).
    // CEP:COST: O(classes).
    // CEP:EVIDENCE: cargo test -p civ-sync test_lockdep_transactionality.
    fn reset_scratch(&mut self) {
        let mut slot = 0;
        while slot < self.classes {
            self.scratch[slot] = UNSEEN;
            slot += 1;
        }
    }
}
