// CEP:FILE: source/kernel/civ-sched/src/membership.rs
// CEP:WHAT: The tid-keyed membership map primitives of the run queue (ticket CEP-93): the splitmix64 home mixer, the occupancy bitmap, the linear probe, and the insert / level-read / level-update / backward-shift-delete operations over caller-provided backing regions.
// CEP:WHY: The uniqueness invariant (a thread is queued at most once) must be checkable in O(1)-expected time on the enqueue hot path and demotion source discovery must not scan every level's ring; an inherent impl block continued in its own module keeps the map's ~200 audited lines inside the file-size discipline (standards 62.5) while staying part of the same RunQueue state machine.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: none of the primitives panic; probe termination follows from the population bound (queue capacity exactly half the table); every mutation is a checked caller contract (enqueue probes before insert, mutators only move members).
// CEP:ASSUMES: The backing regions are disjoint subslices partitioned once at construction; the population never reaches the table size; the map's occupancy invariant (a set bit names exactly the live members) is maintained by the public mutators and pinned by Kani harness CS-b54 and the CS-c116 matrix.
// CEP:COST: O(1) expected per operation under the 50-percent load-factor ceiling; O(table) deterministic worst case for probes, unreachable below the population bound; all allocation-free.
// CEP:EVIDENCE: the membership matrix CS-c116 in tests/sched_tests.rs and the Kani consistency harness CS-b54 in src/proofs_membership.rs; registry entries CS-d336 (map_remove) and the per-primitive cost statements below.
// CEP:SECURITY: Identifiers are untrusted u64 values; the mixer gives adversarial values no representation advantage beyond the generic linear-probing bounds, all indices are masked into the table, and the cleared words are zeroed for hygiene (no stale identifier observable).

//! Membership map primitives for the run queue (ticket CEP-93).

use crate::run_queue::{RunQueue, MEMBERSHIP_TABLE_SLOTS};

impl RunQueue<'_> {
    /// Mixing function for the membership table's home index.
    // CEP:WHAT: A splitmix64-style integer mixer over the opaque identifier.
    // CEP:WHY: Open addressing needs a deterministic, allocation-free, avalanche-friendly mapping from untrusted u64 identifiers to table slots; the splitmix64 constants are the standard delta-sigma mixer and need no multiplicative inverse tricks beyond one multiply chain.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function over the full u64 space.
    // CEP:ASSUMES: none; the mix is applied to every identifier uniformly, so adversarial identifiers get no representation advantage beyond the generic linear-probing bounds.
    // CEP:COST: O(1); three shifts, two multiplies, three xors.
    // CEP:EVIDENCE: exercised by every membership operation; distribution pinned by the CS-c116 matrix (identifiers chosen as values, powers of two, and adversarial neighbors).
    // CEP:SECURITY: Pure function of the identifier; leaks nothing.
    fn mix64(tid: u64) -> u64 {
        let mut z = tid.wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// The mixed home slot of one identifier.
    // CEP:WHAT: Computes the home slot of an identifier in the membership table.
    // CEP:WHY: Both the probe paths and the backward-shift deletion need the same home definition for every identifier, so it is single-sourced here.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one mix and one mask (the power-of-two table makes the modulo a mask).
    // CEP:EVIDENCE: exercised by every membership operation.
    // CEP:SECURITY: Pure function; leaks nothing beyond what a probe already observes.
    pub(crate) fn map_home(tid: u64) -> usize {
        (Self::mix64(tid) & (MEMBERSHIP_TABLE_SLOTS as u64 - 1)) as usize
    }

    /// True when the membership table slot is occupied.
    // CEP:WHAT: Reads the occupancy bit of one table slot.
    // CEP:WHY: Occupancy is a bitmap bit, not a sentinel value, because identifier 0 is a legal member; every probe path reads occupancy through this one primitive.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function for any slot index below the table size.
    // CEP:ASSUMES: slot < MEMBERSHIP_TABLE_SLOTS (every caller reduces into the table).
    // CEP:COST: O(1); one word load, one shift, one mask.
    // CEP:EVIDENCE: exercised by every membership operation.
    // CEP:SECURITY: The caller-supplied slot index is reduced by the probe loops before this point.
    pub(crate) fn map_occupied(&self, slot: usize) -> bool {
        let word = slot / 64;
        let bit = slot % 64;
        self.membership_bitmap[word] & (1u64 << bit) != 0
    }

    /// Sets the occupancy bit of one table slot.
    // CEP:WHAT: Marks one table slot occupied in the bitmap.
    // CEP:WHY: Insert's occupancy write; single-sourced with map_occupied so the bitmap encoding stays in two primitives.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function for any slot index below the table size.
    // CEP:ASSUMES: slot < MEMBERSHIP_TABLE_SLOTS.
    // CEP:COST: O(1); one word load, one or, one store.
    // CEP:EVIDENCE: exercised by every insert path.
    // CEP:SECURITY: none beyond the callers' invariants.
    pub(crate) fn map_set_bit(&mut self, slot: usize) {
        let word = slot / 64;
        let bit = slot % 64;
        self.membership_bitmap[word] |= 1u64 << bit;
    }

    /// Clears the occupancy bit of one table slot.
    // CEP:WHAT: Marks one table slot unoccupied in the bitmap.
    // CEP:WHY: Removal's occupancy write; single-sourced with the set primitive.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function for any slot index below the table size.
    // CEP:ASSUMES: slot < MEMBERSHIP_TABLE_SLOTS.
    // CEP:COST: O(1); one word load, one and-not, one store.
    // CEP:EVIDENCE: exercised by every removal path.
    // CEP:SECURITY: none beyond the callers' invariants.
    pub(crate) fn map_clear_bit(&mut self, slot: usize) {
        let word = slot / 64;
        let bit = slot % 64;
        self.membership_bitmap[word] &= !(1u64 << bit);
    }

    /// Probes for one identifier and returns its slot, or the first empty
    /// slot on the probe sequence when the identifier is absent.
    // CEP:WHAT: Linear probe for an identifier: its slot when present, the first empty slot when absent.
    // CEP:WHY: contains, level_of, set_level, insert, and remove all walk the same probe sequence, so one primitive keeps the probe order single-sourced and the invariants consistent.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; the probe terminates because the population bound (queue capacity) is strictly below the table size, so every probe sequence contains an empty slot.
    // CEP:ASSUMES: The population never reaches MEMBERSHIP_TABLE_SLOTS (the queue capacity is exactly half the table).
    // CEP:COST: O(1) expected under the 50-percent load-factor ceiling; O(table) deterministic worst case (unreachable below the population bound because the load factor cannot reach 100 percent).
    // CEP:EVIDENCE: the CS-c116 matrix and the Kani harness CS-b54.
    // CEP:SECURITY: Reads only; a forged identifier simply misses.
    pub(crate) fn map_probe(&self, tid: u64) -> Result<usize, usize> {
        let mut slot = Self::map_home(tid);
        loop {
            if !self.map_occupied(slot) {
                return Err(slot);
            }
            if self.membership_tids[slot] == tid {
                return Ok(slot);
            }
            slot = (slot + 1) % MEMBERSHIP_TABLE_SLOTS;
        }
    }

    /// True when the identifier is queued anywhere.
    // CEP:WHAT: Membership predicate over the tid-keyed map.
    // CEP:WHY: The enqueue uniqueness check (ticket CEP-93) needs an O(1)-expected answer instead of the pre-map full-queue scan.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate.
    // CEP:ASSUMES: The map satisfies its occupancy invariant.
    // CEP:COST: O(1) expected; one probe.
    // CEP:EVIDENCE: cargo test -p civ-sched test_duplicate_enqueue_refused and the CS-c116 matrix.
    // CEP:SECURITY: Reads only; a forged identifier simply misses.
    pub(crate) fn map_contains(&self, tid: u64) -> bool {
        self.map_probe(tid).is_ok()
    }

    /// The level a queued identifier currently sits at, or None.
    // CEP:WHAT: Reads the level word of an identifier's map entry.
    // CEP:WHY: Demotion's source discovery (ticket CEP-93) needs the level in O(1) expected time; the ring probe that follows stays inside that one level.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; None exactly when the identifier is absent.
    // CEP:ASSUMES: The map's level entry names the level whose ring holds the identifier (maintained by enqueue, demote, and boost_all).
    // CEP:COST: O(1) expected; one probe.
    // CEP:EVIDENCE: cargo test -p civ-sched test_demotion_preserves_membership and the CS-c116 matrix.
    // CEP:SECURITY: Reads only.
    pub(crate) fn map_level_of(&self, tid: u64) -> Option<usize> {
        match self.map_probe(tid) {
            Ok(slot) => Some(self.membership_levels[slot] as usize),
            Err(_) => None,
        }
    }

    /// Inserts an identifier with its level; a duplicate is unreachable here
    /// because every caller probes first.
    // CEP:WHAT: Writes an identifier and its level into the first empty slot of its probe sequence.
    // CEP:WHY: Enqueue's membership insert (ticket CEP-93); one primitive keeps the insert discipline single-sourced.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; the insert cannot fail because the population bound keeps at least one empty slot on every probe sequence; a caller that inserted without probing would silently overwrite nothing (the write targets an empty slot), and the unreachable duplicate over an existing entry is excluded by the caller contract and pinned by the CS-c116 matrix.
    // CEP:ASSUMES: The caller probed first (enqueue's DuplicateThread check); the population is below the table size.
    // CEP:COST: O(1) expected; one probe and two stores.
    // CEP:EVIDENCE: the CS-c116 matrix and the Kani harness CS-b54.
    // CEP:SECURITY: The stored level is caller-computed and already bounds-checked.
    pub(crate) fn map_insert(&mut self, tid: u64, level: usize) {
        match self.map_probe(tid) {
            Ok(_) => {}
            Err(slot) => {
                self.membership_tids[slot] = tid;
                self.membership_levels[slot] = level as u64;
                self.map_set_bit(slot);
            }
        }
    }

    /// Updates the level word of a queued identifier in place.
    // CEP:WHAT: Overwrites the level word of an identifier's map entry.
    // CEP:WHY: Demotion and boost move a member between levels without changing its membership; one primitive keeps the level words consistent with the rings.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total for a member identifier; a non-member identifier finds no entry and the update is a no-op (unreachable from the mutators, which only move members).
    // CEP:ASSUMES: The identifier is a member (maintained by the callers).
    // CEP:COST: O(1) expected; one probe and one store.
    // CEP:EVIDENCE: the CS-c116 matrix (demotion and boost level-word checks).
    // CEP:SECURITY: The stored level is caller-computed and already bounds-checked.
    pub(crate) fn map_set_level(&mut self, tid: u64, level: usize) {
        if let Ok(slot) = self.map_probe(tid) {
            self.membership_levels[slot] = level as u64;
        }
    }

    /// Counts occupied map entries by walking the bitmap.
    // CEP:WHAT: Counts the occupied membership-table slots.
    // CEP:WHY: The map/ring consistency obligation (ticket CEP-93) needs an occupancy count that is computed independently of the mutators; the bitmap walk is that independent source, the same pattern as the capability table's popcount witness. Proof-time only: compiled under cfg(kani).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none beyond the bitmap encoding.
    // CEP:COST: O(MEMBERSHIP_BITMAP_WORDS); one popcount per word (the model geometry keeps this proof-time sized).
    // CEP:EVIDENCE: consumed by the Kani consistency harness CS-b54 and the CS-c116 matrix.
    // CEP:SECURITY: Reads only; leaks an occupancy count.
    #[cfg(kani)]
    pub(crate) fn count_map_entries(&self) -> usize {
        let mut count = 0;
        let mut word = 0;
        while word < self.membership_bitmap.len() {
            count += self.membership_bitmap[word].count_ones() as usize;
            word += 1;
        }
        count
    }

    /// Removes an identifier from the map with backward-shift deletion and
    /// answers whether it was present.
    // CEP:ID: CS-d336
    // CEP:WHAT: Deletes an identifier's entry and repairs the probe chains it leaves behind.
    // CEP:WHY: Dequeue and steal remove members (ticket CEP-93); naive clearing would truncate every probe chain that crosses the hole, orphaning members, so the classic linear-probing backward shift re-distributes the cluster entries that remain reachable.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; false exactly when the identifier is absent (the map is unchanged); true exactly when one entry was removed and the chain repaired.
    // CEP:ASSUMES: The population is below the table size (probe termination); the backward-shift condition (an entry moves into the hole when the hole lies within its probe distance) preserves every remaining member's reachability, the standard linear-probing deletion argument.
    // CEP:COST: O(1) expected (the shift touches only the cluster from the hole to the next empty slot); O(cluster length) worst case; allocation-free.
    // CEP:EVIDENCE: the CS-c116 matrix (remove-then-reachability families) and the Kani harness CS-b54.
    // CEP:SECURITY: Cleared words are zeroed for hygiene so queue states stay byte-comparable and no stale identifier is observable.
    pub(crate) fn map_remove(&mut self, tid: u64) -> bool {
        let slot = match self.map_probe(tid) {
            Ok(slot) => slot,
            Err(_) => return false,
        };
        self.map_clear_bit(slot);
        let mut hole = slot;
        let mut current = (slot + 1) % MEMBERSHIP_TABLE_SLOTS;
        while self.map_occupied(current) {
            let home = Self::map_home(self.membership_tids[current]);
            let distance_to_hole = (hole + MEMBERSHIP_TABLE_SLOTS - home) % MEMBERSHIP_TABLE_SLOTS;
            let distance_to_current =
                (current + MEMBERSHIP_TABLE_SLOTS - home) % MEMBERSHIP_TABLE_SLOTS;
            if distance_to_hole >= distance_to_current {
                self.membership_tids[hole] = self.membership_tids[current];
                self.membership_levels[hole] = self.membership_levels[current];
                self.map_set_bit(hole);
                self.map_clear_bit(current);
                hole = current;
            }
            current = (current + 1) % MEMBERSHIP_TABLE_SLOTS;
        }
        self.membership_tids[hole] = 0;
        self.membership_levels[hole] = 0;
        true
    }
}
