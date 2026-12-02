// CEP:FILE: source/kernel/civ-ac/src/policy.rs
// CEP:WHAT: The bounded security-policy database: the permission classes (Read, Write, Execute), the rule record (subject label, object label, permission, allow-or-deny bit), and the PolicyDb over caller backing with duplicate-rejecting insertion and exact-match-only lookup.
// CEP:WHY: design.md 9.2 lists the security policy database and default-deny rules as access-control components; a bounded, exact-match database over caller backing keeps the policy surface total, transactional, and free of wildcard or most-specific-rule ambiguity that would make the default-deny property unprovable.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Construction rejects an empty backing with BackingTooSmall; insertion rejects an exact-duplicate triple with RuleDuplicate and a full backing with PolicyFull, mutating nothing on rejection; lookup returns Option and never fails.
// CEP:ASSUMES: The backing slice is caller-owned memory of Rule values; the model bound on rule capacity is the backing length (the larger kernel rule capacity and the loading and signing machinery are the CEP-153 policy-administration increment); rules are exact triples only — no wildcard, range, or ordering semantics.
// CEP:COST: O(1) construction validation; insertion is O(len) (duplicate scan plus one write); lookup is O(len); every operation constant memory beyond the backing.
// CEP:EVIDENCE: duplicate, full, and backing assertions in tests/ac_tests.rs; the exact-match default-deny contract in proof_evaluate_default_deny.
// CEP:SECURITY: Rules are administrative data, but the insert path still treats them as untrusted (threat model TM-2): duplicates are rejected rather than resolved, capacity is enforced, and nothing about a rejected rule leaks into the database.

//! The bounded security-policy database.

use crate::error::AcError;
use crate::label::Label;

/// The permission class a rule decides over.
///
/// The three classes cover the object-access operations the model guards
/// (design.md 9.2 mandatory access restrictions). `Default` is `Read`,
/// the first variant, used only to initialize unused backing.
// CEP:WHAT: The permission-class enumeration.
// CEP:WHY: design.md 9.2 needs one closed set of permission classes so every rule triple and cache key is comparable; a closed enum keeps the class space total and typed.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type, total over its variants.
// CEP:ASSUMES: The class set is closed; new classes need a registry update.
// CEP:COST: One discriminant; Copy; comparisons O(1).
// CEP:EVIDENCE: class-matching assertions across tests/ac_tests.rs.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Default)]
pub enum Permission {
    /// Read access to the object's content.
    #[default]
    Read,
    /// Write access to the object's content.
    Write,
    /// Execute access to the object (code execution).
    Execute,
}

impl Permission {
    /// The stable ordinal of the permission class.
    ///
    /// The ordinal is the enum discriminant (Read, Write, Execute in
    /// declaration order); the cache hash mixes it into the key so
    /// different classes never collide into one key.
    // CEP:WHAT: Returns the stable ordinal of the permission class.
    // CEP:WHY: The cache hash path needs a fixed-width wire form of the class; deriving it from the discriminant keeps one source of truth for the class order.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over all variants.
    // CEP:ASSUMES: The discriminant order is the declaration order and stable.
    // CEP:COST: O(1); one cast.
    // CEP:EVIDENCE: cache-key assertions in test_cache_invalidation_fails_closed.
    pub const fn ordinal(self) -> u32 {
        self as u32
    }
}

/// One policy rule: the decision for one exact label-and-class triple.
///
/// The triple (subject, object, permission) is the rule identity: two
/// rules with the same triple are duplicates whatever their decision
/// bit, and the database rejects the second insertion rather than
/// resolving the conflict. `Default` is a bottom-label Read rule that
/// denies; used only to initialize unused backing.
// CEP:WHAT: The policy rule record over one exact triple and one decision bit.
// CEP:WHY: design.md 9.2 security policy database needs a value type that makes the exact-match identity explicit in the structure instead of implied by evaluator behavior.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type.
// CEP:ASSUMES: Labels passed the constructor gate; the allow bit is the rule's entire decision semantics.
// CEP:COST: Copy type of two labels, one discriminant, one bit.
// CEP:EVIDENCE: duplicate-rejection assertions in test_policy_rejects_duplicate_and_full.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct Rule {
    /// The subject label the rule applies to.
    pub subject: Label,
    /// The object label the rule applies to.
    pub object: Label,
    /// The permission class the rule decides.
    pub permission: Permission,
    /// The decision bit: true allows the triple, false denies it.
    pub allow: bool,
}

/// The bounded security-policy database over caller backing.
///
/// The database holds at most `backing.len()` rules. Insertion validates
/// duplicates and capacity; lookup is exact-match only. An empty database
/// (length zero over a nonempty backing) is the pure default-deny policy.
// CEP:WHAT: The policy database over a caller-provided mutable rule slice.
// CEP:WHY: design.md 9.2 security policy database as a host-testable model: caller backing keeps the crate allocation-free and the capacity bound explicit, while the admin-side loading and signing stay in the CEP-153 ticket.
// CEP:STATUS: complete
// CEP:FAILURE: new rejects an empty backing; insert rejects duplicates and capacity exhaustion transactionally; lookup and the accessors never fail.
// CEP:ASSUMES: One database per backing at a time, enforced by the mutable borrow; the backing contents before construction are unconstrained and never read until written by insert.
// CEP:COST: O(len) insertion and lookup; no allocation; the backing is the only memory touched.
// CEP:EVIDENCE: capacity, duplicate, and transactionality assertions in tests/ac_tests.rs.
// CEP:SECURITY: The insert path is the administrative boundary; rejected rules leave no trace (threat model TM-2 discipline on administrative input).
pub struct PolicyDb<'a> {
    backing: &'a mut [Rule],
    len: usize,
}

impl<'a> PolicyDb<'a> {
    /// Builds a policy database over a caller-provided backing.
    ///
    /// The backing must hold at least one slot; a zero-length backing is
    /// rejected with `AcError::BackingTooSmall` because a decision
    /// structure that can never hold a rule would silently masquerade as
    /// the default-deny policy — the model fails closed loudly instead.
    // CEP:WHAT: Constructs the policy database with the empty-backing gate.
    // CEP:WHY: Making the zero-capacity rejection explicit keeps the capacity contract visible at the constructor instead of discovered at the first insert (standards Law 6).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns AcError::BackingTooSmall for a zero-length backing; constructs nothing.
    // CEP:ASSUMES: The backing is caller-owned memory; its prior contents are never read.
    // CEP:COST: O(1): one length check.
    // CEP:EVIDENCE: test_structures_reject_empty_backing.
    // CEP:SECURITY: Total over any backing argument; no panic path.
    pub fn new(backing: &'a mut [Rule]) -> Result<PolicyDb<'a>, AcError> {
        if backing.is_empty() {
            return Err(AcError::BackingTooSmall);
        }
        Ok(PolicyDb { backing, len: 0 })
    }

    /// Inserts one rule after duplicate and capacity validation.
    ///
    /// A rule whose exact (subject, object, permission) triple is already
    /// present is rejected with `AcError::RuleDuplicate` whatever its
    /// decision bit: a policy that states both allow and deny for one
    /// triple is a defect to fix at the source, not an ambiguity for the
    /// engine to resolve. A full backing is rejected with
    /// `AcError::PolicyFull`. Rejections are transactional: the database
    /// is unchanged.
    // CEP:ID: CS-d321
    // CEP:WHAT: Validates and appends one rule with duplicate and capacity gates.
    // CEP:WHY: design.md 9.2 security policy database requires the rule set to stay unambiguous and bounded; rejecting duplicates at insert (rather than resolving them at lookup) keeps the evaluator's exact-match contract total and the default-deny property provable.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns RuleDuplicate for an exact triple already present, PolicyFull when the backing is exhausted; writes nothing on either rejection.
    // CEP:ASSUMES: The rule's labels passed the constructor gate; the backing length is the capacity bound.
    // CEP:COST: O(len): one scan over the live rules plus one write.
    // CEP:EVIDENCE: test_policy_rejects_duplicate_and_full; the bounded insertion loop in proof_evaluate_default_deny.
    // CEP:SECURITY: Administrative input is validated, not trusted (TM-2); a rejected rule leaves no state behind.
    pub fn insert(&mut self, rule: Rule) -> Result<(), AcError> {
        for existing in &self.backing[..self.len] {
            if existing.subject == rule.subject
                && existing.object == rule.object
                && existing.permission == rule.permission
            {
                return Err(AcError::RuleDuplicate);
            }
        }
        if self.len == self.backing.len() {
            return Err(AcError::PolicyFull);
        }
        self.backing[self.len] = rule;
        self.len += 1;
        Ok(())
    }

    /// Looks up the decision bit for one exact triple.
    ///
    /// Returns `Some(bit)` for the first rule whose subject, object, and
    /// permission all equal the arguments (uniqueness holds because
    /// duplicates are rejected at insert), or `None` when no rule
    /// matches. The lookup is exact-match only: no wildcard, no range,
    /// no fallback.
    // CEP:WHAT: Scans the live rules for one exact triple.
    // CEP:WHY: The evaluator's default-deny contract needs a lookup whose miss semantics are structural (no match) rather than procedural (best effort), so the absence of a rule is proof-relevant.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total, returns Option.
    // CEP:ASSUMES: The live-rule prefix contains no duplicate triples (insert invariant).
    // CEP:COST: O(len): one scan, early return on the first match.
    // CEP:EVIDENCE: exact-match assertions in test_evaluate_exact_rule_and_default_deny; the reference scan in proof_evaluate_default_deny.
    pub fn lookup(&self, subject: Label, object: Label, permission: Permission) -> Option<bool> {
        for rule in &self.backing[..self.len] {
            if rule.subject == subject && rule.object == object && rule.permission == permission {
                return Some(rule.allow);
            }
        }
        None
    }

    /// The live rules in insertion order.
    // CEP:WHAT: Returns the live-rule prefix as a shared slice.
    // CEP:WHY: Inspection, tests, and the CEP-154 flow analysis need read access to the rule set without a copy; the prefix keeps the not-yet-written backing invisible.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1) slice construction.
    // CEP:EVIDENCE: used by the proof reference scans and the test matrix.
    pub fn rules(&self) -> &[Rule] {
        &self.backing[..self.len]
    }

    /// The number of live rules.
    // CEP:WHAT: Returns the live rule count.
    // CEP:WHY: Capacity accounting for the insert path and the tests.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: capacity assertions in tests/ac_tests.rs.
    pub fn len(&self) -> usize {
        self.len
    }

    /// True when no rule is live (the pure default-deny policy).
    // CEP:WHAT: Reports the empty-policy condition.
    // CEP:WHY: The default-deny property is most visible at the empty boundary; an explicit predicate documents it.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: empty-policy assertions in test_evaluate_exact_rule_and_default_deny.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The maximum number of rules the backing can hold.
    // CEP:WHAT: Returns the rule capacity.
    // CEP:WHY: The PolicyFull boundary needs a visible bound.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The backing length is fixed for the database's lifetime.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: capacity assertions in test_policy_rejects_duplicate_and_full.
    pub fn capacity(&self) -> usize {
        self.backing.len()
    }
}
