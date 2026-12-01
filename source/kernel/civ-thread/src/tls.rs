// CEP:FILE: source/kernel/civ-thread/src/tls.rs
// CEP:WHAT: The thread-local storage model: a bounded array of u64 key-value pairs per thread plus the thread table's fail-closed TLS access surface (design.md 3.3 thread-local storage).
// CEP:WHY: design.md 3.3 names thread-local storage as a thread-manager component; a bounded array over caller-provided slot storage keeps the model allocation-free with a typed exhaustion failure instead of an unbounded hash map, and every table-level access resolves the untrusted identifier first so TLS reads and writes cannot target a dead or forged thread.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: set returns TlsFull when the array is full and the key is absent; table-level get returns TlsKeyAbsent for a missing key; every table-level operation inherits the identifier's typed failure classification; failed operations leave the store unchanged.
// CEP:ASSUMES: The model bound is TLS_PAIR_CAPACITY pairs per thread with arbitrary u64 keys and values; destructor callbacks, lazy allocation, and per-CPU TLS fast paths are UNDEFINED at this increment and declared in the crate docs.
// CEP:COST: O(TLS_PAIR_CAPACITY) linear scan per get/set/remove with early exit; O(1) clear; no allocation.
// CEP:EVIDENCE: unit test test_migration_tls_and_context in source/kernel/civ-thread/tests/thread_resource_tests.rs; Kani harness proof_tls_bounded_and_exact in source/kernel/civ-thread/src/proofs.rs.
// CEP:SECURITY: TLS holds data, not authority; the model grants no keys and the table surface fails closed on untrusted identifiers (threat model TM-3 identifier-forgery class).

//! Thread-local storage model.

use crate::error::ThreadError;
use crate::id::ThreadId;
use crate::table::ThreadTable;

/// The per-thread TLS capacity of the model: the bounded array length.
// CEP:WHAT: The TLS pair capacity constant.
// CEP:WHY: The model bound must be one named constant (standards Law 7) so the exhaustion failure and the Kani bound stay in lockstep with the array type.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The model bound is 4 pairs; the real TLS design may raise it with a registry update.
// CEP:COST: compile-time only; sets the array type size.
// CEP:EVIDENCE: unit test test_migration_tls_and_context in tests/thread_resource_tests.rs; Kani harness proof_tls_bounded_and_exact.
pub const TLS_PAIR_CAPACITY: usize = 4;

/// The thread-local storage of one thread: a bounded array of u64 key-value
/// pairs, stored inline in the thread entry.
// CEP:WHAT: The bounded TLS store holding up to TLS_PAIR_CAPACITY key-value pairs.
// CEP:WHY: Design.md 3.3 thread-local storage; an inline bounded array keeps the entry self-contained over caller-provided backing with no allocation and an exact, typed exhaustion point.
// CEP:STATUS: complete
// CEP:FAILURE: set returns TlsFull when the array is full and the key is not present; get returns None for a missing key; remove returns false for a missing key; nothing mutates on a failed set.
// CEP:ASSUMES: Keys and values are arbitrary u64 data; key uniqueness within the store is an invariant maintained by set and remove.
// CEP:COST: O(TLS_PAIR_CAPACITY) linear scan with early exit per get/set/remove; O(1) clear.
// CEP:EVIDENCE: unit test test_migration_tls_and_context in tests/thread_resource_tests.rs; Kani harness proof_tls_bounded_and_exact.
// CEP:SECURITY: Data only; no authority and no kernel pointers are required to be stored by this model.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct TlsStore {
    // Crate-visible for the CEP-SMT-01 transactionality state witness.
    pub(crate) pairs: [Option<(u64, u64)>; TLS_PAIR_CAPACITY],
}

impl TlsStore {
    /// The uninitialized-store value: every pair slot empty.
    // CEP:WHAT: Constructs the empty TLS store value.
    // CEP:WHY: Thread entries over caller-provided backing must start with a well-defined store; one named empty value makes the initialization contract mechanical.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Key semantics are enforced exclusively by set and remove.
    // CEP:COST: O(1) constant fold of the array repeat.
    // CEP:EVIDENCE: unit test test_full_lifecycle_walk in tests/thread_lifecycle_tests.rs (fresh spawn observes a key-absent store).
    #[inline]
    pub const fn empty() -> Self {
        Self {
            pairs: [None; TLS_PAIR_CAPACITY],
        }
    }

    /// Reads the value stored under `key`, or None when the key is absent.
    // CEP:WHAT: Looks up one key in the bounded TLS array.
    // CEP:WHY: Design.md 3.3 thread-local storage reads; the linear scan with early exit is the honest cost of a bounded array model.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; a missing key is a None result, not an error; the table surface classifies it as TlsKeyAbsent.
    // CEP:ASSUMES: Key uniqueness holds (enforced by set and remove).
    // CEP:COST: O(TLS_PAIR_CAPACITY) with early exit.
    // CEP:EVIDENCE: unit test test_migration_tls_and_context in tests/thread_resource_tests.rs.
    #[inline]
    pub fn get(&self, key: u64) -> Option<u64> {
        for slot in self.pairs.iter() {
            if let Some((existing_key, existing_value)) = *slot {
                if existing_key == key {
                    return Some(existing_value);
                }
            }
        }
        None
    }

    /// Stores `value` under `key`, replacing an existing pair in place, or
    /// taking a free slot; a full array with an absent key is TlsFull.
    // CEP:WHAT: Writes one key-value pair into the bounded TLS array with in-place replacement.
    // CEP:WHY: Design.md 3.3 thread-local storage writes; replacement before append keeps the uniqueness invariant and the capacity semantics exact, and the typed TlsFull failure makes exhaustion loud (standards 66.1).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns TlsFull when every slot is occupied and the key is not present; the store is unchanged on that error.
    // CEP:ASSUMES: Keys are arbitrary u64 values; uniqueness is maintained by this operation.
    // CEP:COST: O(TLS_PAIR_CAPACITY) with early exit.
    // CEP:EVIDENCE: unit test test_migration_tls_and_context in tests/thread_resource_tests.rs; Kani harness proof_tls_bounded_and_exact.
    pub fn set(&mut self, key: u64, value: u64) -> Result<(), ThreadError> {
        for slot in self.pairs.iter_mut() {
            if let Some((existing_key, _)) = *slot {
                if existing_key == key {
                    *slot = Some((key, value));
                    return Ok(());
                }
            }
        }
        for slot in self.pairs.iter_mut() {
            if slot.is_none() {
                *slot = Some((key, value));
                return Ok(());
            }
        }
        Err(ThreadError::TlsFull)
    }

    /// Removes the pair stored under `key`; returns whether a pair was removed.
    // CEP:WHAT: Removes one key from the bounded TLS array.
    // CEP:WHY: Design.md 3.3 thread-local storage teardown; the boolean result keeps a missing-key removal an explicit, checkable outcome instead of a silent no-op.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; a missing key is a false result.
    // CEP:ASSUMES: none.
    // CEP:COST: O(TLS_PAIR_CAPACITY) with early exit.
    // CEP:EVIDENCE: unit test test_migration_tls_and_context in tests/thread_resource_tests.rs.
    pub fn remove(&mut self, key: u64) -> bool {
        for slot in self.pairs.iter_mut() {
            if let Some((existing_key, _)) = *slot {
                if existing_key == key {
                    *slot = None;
                    return true;
                }
            }
        }
        false
    }

    /// Empties every pair slot; used at thread destruction.
    // CEP:WHAT: Clears the bounded TLS array.
    // CEP:WHY: Thread destruction (design.md 3.3) must not leave destroyed-thread TLS readable from a reused slot; one clear primitive keeps destruction scrubbing single-sourced.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(TLS_PAIR_CAPACITY).
    // CEP:EVIDENCE: unit test test_migration_tls_and_context in tests/thread_resource_tests.rs (destroyed thread's TLS is unreadable).
    #[inline]
    pub fn clear(&mut self) {
        for slot in self.pairs.iter_mut() {
            *slot = None;
        }
    }
}

impl ThreadTable<'_> {
    /// Reads the thread-local value stored under `key` by the resolved
    /// thread.
    // CEP:WHAT: Resolves a thread identifier and reads one TLS key from that thread.
    // CEP:WHY: Design.md 3.3 thread-local storage; every TLS read must pass the identifier's fail-closed resolution so a forged or stale identifier cannot read another thread's storage.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidTid, TidEmpty, or StaleTid for unresolvable identifiers, TlsKeyAbsent when the thread holds no pair under the key.
    // CEP:ASSUMES: The identifier is an untrusted u64; the key is unstructured data.
    // CEP:COST: O(1) resolution plus O(TLS_PAIR_CAPACITY) scan.
    // CEP:EVIDENCE: unit test test_migration_tls_and_context in tests/thread_resource_tests.rs.
    // CEP:SECURITY: Cross-thread TLS reads are refused by the identifier resolution (threat model TM-3 class).
    pub fn tls_get(&self, tid: ThreadId, key: u64) -> Result<u64, ThreadError> {
        let index = self.resolve(tid)?;
        match self.slots[index].tls.get(key) {
            Some(value) => Ok(value),
            None => Err(ThreadError::TlsKeyAbsent),
        }
    }

    /// Stores a thread-local value under `key` for the resolved thread.
    // CEP:WHAT: Resolves a thread identifier, refuses terminal threads, and writes one TLS key-value pair into that thread.
    // CEP:WHY: Design.md 3.3 thread-local storage; the write path inherits the fail-closed resolution and the store's typed exhaustion so a full bounded array is never silently truncated, and a destroyed or exited thread accepts no new thread-local state.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidTid, TidEmpty, or StaleTid for unresolvable identifiers, IllegalTransition when the thread is terminal (Exited or Reaped), TlsFull when the thread's TLS array is full and the key is absent; the store is unchanged on every error.
    // CEP:ASSUMES: The identifier is an untrusted u64; keys and values are data.
    // CEP:COST: O(1) resolution plus O(TLS_PAIR_CAPACITY) scan.
    // CEP:EVIDENCE: unit test test_migration_tls_and_context in tests/thread_resource_tests.rs; Kani harness proof_tls_bounded_and_exact.
    pub fn tls_set(&mut self, tid: ThreadId, key: u64, value: u64) -> Result<(), ThreadError> {
        let index = self.resolve(tid)?;
        if self.slots[index].state.is_terminal() {
            return Err(ThreadError::IllegalTransition);
        }
        self.slots[index].tls.set(key, value)
    }

    /// Removes the thread-local pair under `key` from the resolved thread;
    /// returns whether a pair was removed.
    // CEP:WHAT: Resolves a thread identifier and removes one TLS key from that thread.
    // CEP:WHY: Design.md 3.3 thread-local storage teardown needs the identifier-checked remove so removals cannot cross threads.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidTid, TidEmpty, or StaleTid for unresolvable identifiers; a missing key is a false result.
    // CEP:ASSUMES: The identifier is an untrusted u64.
    // CEP:COST: O(1) resolution plus O(TLS_PAIR_CAPACITY) scan.
    // CEP:EVIDENCE: unit test test_migration_tls_and_context in tests/thread_resource_tests.rs.
    pub fn tls_remove(&mut self, tid: ThreadId, key: u64) -> Result<bool, ThreadError> {
        let index = self.resolve(tid)?;
        Ok(self.slots[index].tls.remove(key))
    }
}
