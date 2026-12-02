// CEP:FILE: source/kernel/civ-ac/src/cache.rs
// CEP:WHAT: The permission cache: a bounded direct-mapped cache over caller backing keyed by the (subject, object, permission) triple with a documented non-cryptographic multiplicative hash, epoch-tagged entries, fail-closed probing, recompute-and-fill querying, and the epoch-bump invalidation.
// CEP:WHY: design.md 9.2 lists the permission cache and permission invalidation as access-control components; the cache must never widen access, so a hit requires a full key match plus an epoch match, stale entries are never served, and the recompute path re-evaluates against the live policy — the revoked-rule-never-serves-an-allow property (proof_cache_invalidation_fail_closed).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Construction rejects an empty backing with BackingTooSmall and initializes every slot to the unoccupied state; probing returns CacheMiss for an absent or colliding key and CacheStale for an epoch mismatch — never a stale decision; query is total and returns the live policy's decision; invalidation never fails.
// CEP:ASSUMES: The backing slice is caller-owned memory of CacheEntry values with unconstrained prior contents (the constructor overwrites every slot); the hash is a distribution aid, not a security boundary — every hit is verified by full key comparison, so collisions degrade to re-evaluation, never to a wrong decision; the epoch is a wrapping u32 and the cache is single-owner until the design.md 3.5 synchronization increment.
// CEP:COST: O(1) probe, fill, and invalidate; query is O(len) of the policy's evaluator when it misses, O(1) on a hit; construction is O(capacity); no allocation.
// CEP:EVIDENCE: hit, stale, miss, refill, and invalidation assertions in tests/ac_tests.rs; proof_cache_invalidation_fail_closed over symbolic keys and bounded invalidation sequences.
// CEP:SECURITY: A cache that widens access is an escalation (threat model TM-2: a caller probing with crafted keys, and an administrator revoking rules); the fail-closed direction is fixed: stale entries deny service, and only the live policy grants.

//! The permission cache with fail-closed invalidation.

use crate::error::AcError;
use crate::evaluate::Decision;
use crate::label::Label;
use crate::policy::{Permission, PolicyDb};

/// The first epoch value a fresh cache stamps.
///
/// The zero epoch is the un-stamped state a fresh cache starts from, so
/// the first stamped entries carry the value after it.
// CEP:WHAT: The epoch origin constant.
// CEP:WHY: One named constant keeps the epoch origin explicit instead of a bare literal, and documents that the zero epoch is the fresh-cache state.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The value is the origin, not a tunable.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: epoch assertions in tests/ac_tests.rs.
pub const EPOCH_FIRST: u32 = 0;

/// The hash basis: the offset every key fold starts from.
// CEP:WHAT: The non-cryptographic hash basis constant.
// CEP:WHY: The multiplicative fold needs a fixed nonzero start; naming it keeps the hash shape documented in one place.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The value is fixed; changing it changes only key distribution.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: distribution exercised by the cache test matrix.
const HASH_BASIS: u32 = 2166136261;

/// The hash stride: the multiplier each key component folds under.
// CEP:WHAT: The non-cryptographic hash stride constant.
// CEP:WHY: A small odd multiplier keeps the fold cheap and position-sensitive; naming it keeps the hash shape documented.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The value is fixed; it is the hash's per-component stride.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: distribution exercised by the cache test matrix.
const HASH_STRIDE: u32 = 31;

/// The final hash mix multiplier.
// CEP:WHAT: The non-cryptographic final mix constant.
// CEP:WHY: The multiplicative mix spreads the folded key across the u32 space before the modulo; the constant is the golden-ratio multiplier, a standard spreader.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The value is fixed; it is not a security parameter (see the file header's hash assumption).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: distribution exercised by the cache test matrix.
const HASH_MIX: u32 = 2654435761;

/// One direct-mapped cache slot.
///
/// A slot holds the key it was filled under (subject, object,
/// permission), the decision computed for that key, and the epoch the
/// fill ran at. A probe serves the decision only when the slot is
/// occupied, the key matches exactly, and the epoch equals the cache's
/// current epoch. `empty` is the unoccupied state; the default decision
/// it parks is the fail-closed deny default, never consulted because
/// the occupied flag is checked first.
// CEP:WHAT: The cache slot record over key, decision, and epoch.
// CEP:WHY: The direct-mapped cache needs the full key stored per slot (tag verification) and the epoch stamp (invalidation); keeping both in one record makes the hit condition one conjunction.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type whose occupancy flag gates every read.
// CEP:ASSUMES: Occupied slots always carry a key that was hashed to this slot's index; unoccupied slots carry the fail-closed parked values.
// CEP:COST: Copy type of two labels, one permission, one decision, one epoch, one flag.
// CEP:EVIDENCE: hit and stale assertions in tests/ac_tests.rs.
// CEP:SECURITY: The parked decision of an empty slot is DenyDefault: an uninitiated read fails closed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CacheEntry {
    occupied: bool,
    subject: Label,
    object: Label,
    permission: Permission,
    decision: Decision,
    epoch: u32,
}

impl CacheEntry {
    /// The unoccupied slot state.
    ///
    /// The parked decision is the deny default and the parked epoch is
    /// the epoch origin; neither is ever consulted for an unoccupied
    /// slot, and the deny default is the fail-closed park regardless.
    // CEP:WHAT: Constructs the unoccupied cache slot.
    // CEP:WHY: The constructor's initialization pass needs one total unoccupied value; parking the deny default documents that even a misread of an empty slot denies.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total constructor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); compile-time constructible.
    // CEP:EVIDENCE: initialization exercised by every cache test.
    // CEP:SECURITY: The parked decision is DenyDefault (fail closed).
    pub fn empty() -> CacheEntry {
        CacheEntry {
            occupied: false,
            subject: Label::default(),
            object: Label::default(),
            permission: Permission::default(),
            decision: Decision::DenyDefault,
            epoch: EPOCH_FIRST,
        }
    }
}

/// The bounded direct-mapped permission cache over caller backing.
///
/// Lookup (`probe`) is the pure path: it serves a decision only on a
/// full key match plus an epoch match, and reports a typed miss
/// otherwise. `query` is the full path: on a probe miss it re-evaluates
/// against the live policy and refills the slot stamped with the current
/// epoch. `invalidate` bumps the epoch, which retires every entry at
/// once (the design.md 9.2 permission-invalidation component): a stale
/// entry is never served, so a rule revoked in the policy can never
/// come back out of the cache.
// CEP:WHAT: The permission cache over a caller-provided mutable slot slice with an epoch counter.
// CEP:WHY: design.md 9.2 permission cache and permission invalidation: the cache must be an accelerator that cannot widen access, which the epoch tag plus full-key verification guarantees structurally.
// CEP:STATUS: complete
// CEP:FAILURE: new rejects an empty backing; probe returns typed misses (never a stale decision); query is total; invalidate is total.
// CEP:ASSUMES: The backing is caller-owned memory of unconstrained prior contents (the constructor overwrites every slot); the epoch wraps after the full u32 orbit of invalidations — an alias then requires an entry to survive the whole orbit without its slot being refilled, and any refill stamps the current epoch, so the residual is the recorded wrap hazard, not a wrong decision path; collisions evict (direct-mapped, no associativity).
// CEP:COST: O(1) probe, fill, and invalidate; O(policy len) query on a miss; O(capacity) construction; no allocation.
// CEP:EVIDENCE: the invalidation matrix in tests/ac_tests.rs; proof_cache_invalidation_fail_closed.
// CEP:SECURITY: Fail-closed by structure: the served-decision condition is the conjunction of occupancy, key equality, and epoch equality (TM-2 on crafted keys; CIV-REQ-010 on revoked rules).
pub struct PermissionCache<'a> {
    slots: &'a mut [CacheEntry],
    epoch: u32,
}

impl<'a> PermissionCache<'a> {
    /// Builds the cache over a caller-provided backing.
    ///
    /// The backing must hold at least one slot; a zero-length backing
    /// is rejected with `AcError::BackingTooSmall`. Every slot is
    /// overwritten with the unoccupied state, because the caller's
    /// prior memory contents are untrusted (TM-2): an occupancy flag
    /// read from garbage memory could serve a garbage decision.
    // CEP:ID: CS-d324
    // CEP:WHAT: Constructs the cache with the empty-backing gate and the full-slot initialization pass.
    // CEP:WHY: The cache's fail-closed property starts at construction: unconstrained backing memory must become deterministically unoccupied before any probe, and the capacity contract must be visible at the constructor.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns AcError::BackingTooSmall for a zero-length backing and constructs nothing; otherwise every slot is unoccupied afterwards.
    // CEP:ASSUMES: The backing is caller-owned memory; the pass writes every slot once.
    // CEP:COST: O(capacity): one write per slot.
    // CEP:EVIDENCE: test_structures_reject_empty_backing; the initialized state asserted across the cache matrix.
    // CEP:SECURITY: The initialization pass is the TM-2 gate on backing memory: garbage occupancy can never be probed as a hit.
    pub fn new(backing: &'a mut [CacheEntry]) -> Result<PermissionCache<'a>, AcError> {
        if backing.is_empty() {
            return Err(AcError::BackingTooSmall);
        }
        for slot in backing.iter_mut() {
            *slot = CacheEntry::empty();
        }
        Ok(PermissionCache {
            slots: backing,
            epoch: EPOCH_FIRST,
        })
    }

    /// The current epoch.
    ///
    /// The value starts at the epoch origin and advances once per
    /// invalidation, wrapping at the u32 boundary.
    // CEP:WHAT: Returns the current epoch counter.
    // CEP:WHY: Tests and the CEP-153 policy-change wiring observe the invalidation state through one accessor.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: epoch assertions in tests/ac_tests.rs.
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Bumps the epoch, retiring every entry at once.
    ///
    /// Invalidation is the policy-change signal (the CEP-153
    /// administration wiring calls it on every rule change). The epoch
    /// wraps at the u32 boundary by documented design: an alias then
    /// requires a stale entry to survive the full orbit of
    /// invalidations without its slot being refilled, and every refill
    /// stamps the current epoch — the recorded residual, never a
    /// served stale allow inside realistic lifetimes.
    // CEP:WHAT: Advances the epoch counter to retire all entries.
    // CEP:WHY: design.md 9.2 permission invalidation: one bump retires the whole cache atomically with the policy change, which is what makes the revoked-rule property (no stale allow after invalidation) structural.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total, wrapping by design.
    // CEP:ASSUMES: The caller invalidates on every policy change; the wrap residual is documented above.
    // CEP:COST: O(1): one wrapping increment.
    // CEP:EVIDENCE: proof_cache_invalidation_fail_closed; test_cache_invalidation_fails_closed.
    // CEP:SECURITY: The fail-closed invalidation boundary (CIV-REQ-010).
    pub fn invalidate(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
    }

    /// The pure probe: serves a decision only on a full live match.
    ///
    /// Returns `Ok(decision)` only when the slot the key hashes to is
    /// occupied, holds exactly this key, and was filled in the current
    /// epoch. An absent key or a colliding different key returns
    /// `Err(AcError::CacheMiss)`; a key match with a stale epoch
    /// returns `Err(AcError::CacheStale)` (the informational signal
    /// that the entry must be recomputed). A stale entry is never
    /// served: the served-decision condition is the conjunction of
    /// occupancy, key equality, and epoch equality.
    // CEP:ID: CS-d325
    // CEP:WHAT: Probes one key with the occupancy, key, and epoch gates.
    // CEP:WHY: The cache's safety condition must exist as one pure function so the proof can pin the exact iff: hit exactly when the slot is occupied, the key matches, and the epoch matches — never a stale or colliding serve (TM-2 on crafted keys).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns CacheMiss or CacheStale as documented; never panics and never serves an unverified entry.
    // CEP:ASSUMES: The slots were initialized by the constructor and are only written by fill.
    // CEP:COST: O(1): one hash, one index, one conjunction of comparisons.
    // CEP:EVIDENCE: the stale and miss arms in test_cache_invalidation_fails_closed; the epoch-match premise in proof_cache_invalidation_fail_closed.
    // CEP:SECURITY: The fail-closed serve condition (CIV-REQ-010; TM-2).
    pub fn probe(
        &self,
        subject: Label,
        object: Label,
        permission: Permission,
    ) -> Result<Decision, AcError> {
        let slot = &self.slots[self.slot_index(subject, object, permission)];
        if !slot.occupied
            || slot.subject != subject
            || slot.object != object
            || slot.permission != permission
        {
            return Err(AcError::CacheMiss);
        }
        if slot.epoch != self.epoch {
            return Err(AcError::CacheStale);
        }
        Ok(slot.decision)
    }

    /// Refills the slot for one key with a freshly computed decision.
    ///
    /// The entry is written with the current epoch and evicts whatever
    /// occupied the slot (direct-mapped: a colliding key replaces the
    /// prior occupant). The decision is the caller's — the
    /// recompute-and-fill path evaluates the live policy first; the
    /// cache stores, it never decides.
    // CEP:WHAT: Writes one decision into the key's slot stamped with the current epoch.
    // CEP:WHY: The fill path must stamp the current epoch so the entry is servable exactly until the next invalidation; centralizing the stamp keeps the invariant (filled entries carry the fill-time epoch) in one place.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total, evicts on collision by design.
    // CEP:ASSUMES: The decision was computed against the live policy for this exact key.
    // CEP:COST: O(1): one hash, one index, one write.
    // CEP:EVIDENCE: the refill assertions in test_cache_invalidation_fails_closed; the recompute-fill premise in proof_cache_invalidation_fail_closed.
    // CEP:SECURITY: The cache stores administrative decisions; the stamp discipline is what makes revocation stick.
    pub fn fill(
        &mut self,
        subject: Label,
        object: Label,
        permission: Permission,
        decision: Decision,
    ) {
        let index = self.slot_index(subject, object, permission);
        self.slots[index] = CacheEntry {
            occupied: true,
            subject,
            object,
            permission,
            decision,
            epoch: self.epoch,
        };
    }

    /// The full path: serve the live cache or recompute and fill.
    ///
    /// On a probe hit the cached decision is returned; on a miss
    /// (absent, colliding, or stale) the decision is evaluated against
    /// the live policy, the slot is refilled with the current epoch,
    /// and the fresh decision is returned. The function is total: no
    /// input fails, and the returned decision always equals what the
    /// live policy evaluates for the key at the time of the call (the
    /// cached value is only served when it was computed under the
    /// current epoch for the exact same key).
    // CEP:ID: CS-d326
    // CEP:WHAT: Serves a decision from the cache or recomputes it against the live policy and fills.
    // CEP:WHY: design.md 9.2 permission cache: the consumer path must be one total function whose result provably agrees with the evaluator at call time, so the cache is invisible to correctness and visible only in cost.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over all inputs.
    // CEP:ASSUMES: The policy reference is the live policy the caller would evaluate against; invalidation is the caller's policy-change signal.
    // CEP:COST: O(1) on a hit; O(policy len) on a miss.
    // CEP:EVIDENCE: the fresh-decision equality assertions in proof_cache_invalidation_fail_closed; test_cache_invalidation_fails_closed.
    // CEP:SECURITY: The recompute path is the anti-staleness boundary: a revoked rule re-decides as the policy now says (CIV-REQ-010).
    pub fn query(
        &mut self,
        policy: &PolicyDb<'_>,
        subject: Label,
        object: Label,
        permission: Permission,
    ) -> Decision {
        if let Ok(cached) = self.probe(subject, object, permission) {
            return cached;
        }
        let decision = policy.evaluate(subject, object, permission);
        self.fill(subject, object, permission, decision);
        decision
    }

    /// The number of cache slots (the direct-mapped capacity).
    // CEP:WHAT: Returns the slot capacity.
    // CEP:WHY: The eviction and index domain needs a visible bound.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The backing length is fixed for the cache's lifetime.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: capacity assertions across the cache matrix.
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// The slot index a key maps to.
    ///
    /// The index is the hash of the key modulo the capacity; the modulo
    /// accepts any capacity, not only powers of the radix.
    // CEP:WHAT: Maps a key to its direct-mapped slot index.
    // CEP:WHY: One mapping function keeps probe and fill in exact agreement (a disagreement would be a correctness defect); centralizing the modulo documents the any-capacity contract.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total (the capacity is nonzero by construction).
    // CEP:ASSUMES: The capacity is at least one (the constructor gate).
    // CEP:COST: O(1): one hash plus one remainder.
    // CEP:EVIDENCE: the probe/fill agreement pinned by proof_cache_invalidation_fail_closed.
    fn slot_index(&self, subject: Label, object: Label, permission: Permission) -> usize {
        (hash_key(subject, object, permission) as usize) % self.slots.len()
    }
}

/// The key hash: a documented non-cryptographic multiplicative fold.
///
/// The fold mixes the two label ordinals pairs and the permission
/// ordinal under a small odd stride from a fixed basis, then one
/// golden-ratio multiplication. The hash is a distribution aid only:
/// every cache hit is verified by full key comparison, so an adversary
/// who collides keys forces re-evaluation, never a wrong decision.
// CEP:WHAT: Hashes one cache key with the multiplicative fold.
// CEP:WHY: The direct-mapped index needs a cheap total spread over the key space; declaring it non-cryptographic and pairing it with full-key verification keeps the security argument honest (TM-2: crafted keys are expected).
// CEP:STATUS: complete
// CEP:FAILURE: none; total over all keys, wrapping arithmetic by design.
// CEP:ASSUMES: The constants are fixed distribution parameters, not security parameters.
// CEP:COST: O(1): a fixed sequence of multiplies and adds.
// CEP:EVIDENCE: the collision path in test_cache_invalidation_fails_closed (a colliding or distinct key returns CacheMiss).
// CEP:SECURITY: Non-cryptographic by declaration; safety rests on key verification, not the hash (TM-2).
fn hash_key(subject: Label, object: Label, permission: Permission) -> u32 {
    let mut acc = HASH_BASIS;
    acc = acc
        .wrapping_mul(HASH_STRIDE)
        .wrapping_add(subject.confidentiality() as u32);
    acc = acc
        .wrapping_mul(HASH_STRIDE)
        .wrapping_add(subject.integrity() as u32);
    acc = acc
        .wrapping_mul(HASH_STRIDE)
        .wrapping_add(object.confidentiality() as u32);
    acc = acc
        .wrapping_mul(HASH_STRIDE)
        .wrapping_add(object.integrity() as u32);
    acc = acc
        .wrapping_mul(HASH_STRIDE)
        .wrapping_add(permission.ordinal());
    acc.wrapping_mul(HASH_MIX)
}
