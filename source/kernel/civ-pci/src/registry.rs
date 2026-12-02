// CEP:FILE: source/kernel/civ-pci/src/registry.rs
// CEP:WHAT: The device registry and driver matching: a bounded, caller-backed array of discovered devices keyed by the bus/device/function address, with duplicate rejection and full-store rejection, and the deterministic two-tier driver match (exact vendor/device pair first, then vendor plus class) over a caller-supplied rule table.
// CEP:WHY: design.md 5.1 requires a device registry with device identity and driver matching as the driver framework's first components, and design.md 1.2 PCI enumeration feeds it; a bounded zero-allocation store with fail-closed insertion keeps the registry's uniqueness and capacity exact (CIV-REQ-009; TM-1 derived identity, TM-2 malicious callers), and the deterministic match order makes the binding decision reproducible in proofs and tests.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: insert returns DuplicateDevice for a repeated address and RegistryFull when the backing has no free slot, mutating nothing on either rejection (transactional); match_driver returns the first matching rule index in the documented tier order or None; every function is total and never panics.
// CEP:ASSUMES: The backing slice is caller-owned kernel memory (uniquely borrowed for the registry's lifetime); records were built from untrusted config-space values already classified by the scan and decoders (TM-1); the rule table is caller-supplied kernel data; a rule with a wildcard device and no class constraint never matches (fail closed).
// CEP:COST: insert is O(count) (duplicate scan) with O(1) rejection paths; find is O(count); match_driver is O(rules) with two passes; no allocation, no state beyond the caller's slice and the count.
// CEP:EVIDENCE: registry insertion and matching tests in source/kernel/civ-pci/tests/pci_registry_tests.rs; Kani harness proof_registry_bdf_unique in src/proofs.rs.
// CEP:SECURITY: Threat model TM-1 (device input): forged identity lands in the registry only as decoded data keyed by address, and duplicates are rejected so one device cannot shadow another's binding; TM-2 (malicious caller): out-of-capacity and duplicate insertions are typed rejections that mutate nothing.

//! The discovered-device registry and the deterministic driver match.

use crate::bar::BarSet;
use crate::config::{Bdf, ClassCode, HeaderType};
use crate::error::PciError;

/// One registered device: its address, identity, header layout, and decoded BARs.
// CEP:WHAT: The registry's device record structure.
// CEP:WHY: design.md 5.1 device identity and driver matching key the registry on the address and match on the identity triple; one Copy record keeps the registry store allocation-free and movable into the caller's backing (CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: none; data structure; the registry's insert is the fallible consumer.
// CEP:ASSUMES: Fields were produced by the scan and decoders (untrusted input already classified, TM-1); the record carries no raw register.
// CEP:COST: O(1) per accessor; Copy type, one BarSet plus identity fields.
// CEP:EVIDENCE: registry tests in tests/pci_registry_tests.rs.
// CEP:SECURITY: Duplicate addresses are rejected at insertion, so a forged re-registration cannot shadow a bound device (TM-1).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DeviceRecord {
    bdf: Bdf,
    vendor: u16,
    device: u16,
    class: ClassCode,
    header: HeaderType,
    bars: BarSet,
}

impl DeviceRecord {
    /// Builds a record from the scanned identity (no decoded BARs yet).
    // CEP:WHAT: Constructs a device record from its identity fields.
    // CEP:WHY: The scan stage registers identity before the BAR probe stage fills the windows; one constructor keeps the two-stage flow explicit (design.md 1.2 enumeration feeding 5.1 registry).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total constructor (the address was already validated by Bdf::new).
    // CEP:ASSUMES: The identity fields are untrusted-derived and already classified (TM-1).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: registry tests in tests/pci_registry_tests.rs.
    pub const fn new(
        bdf: Bdf,
        vendor: u16,
        device: u16,
        class: ClassCode,
        header: HeaderType,
    ) -> Self {
        Self {
            bdf,
            vendor,
            device,
            class,
            header,
            bars: BarSet::empty(),
        }
    }

    /// Replaces the decoded BAR set (the probe stage's result).
    // CEP:WHAT: Attaches the decoded BAR set to a record.
    // CEP:WHY: The registry stores the decoded windows with the device so the driver-matching and MSI-X placement consumers need no second lookup (design.md 5.1 registry; 1.2 resource allocator).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total mutator over a validated set.
    // CEP:ASSUMES: The set came from the crate's BAR decoder.
    // CEP:COST: O(1); one Copy move.
    // CEP:EVIDENCE: registry tests in tests/pci_registry_tests.rs.
    pub fn set_bars(&mut self, bars: BarSet) {
        self.bars = bars;
    }

    /// The device's address (the registry key).
    // CEP:WHAT: Returns the record's address.
    // CEP:WHY: Duplicate detection and lookups key on it; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: registry tests in tests/pci_registry_tests.rs; proof_registry_bdf_unique.
    pub const fn bdf(&self) -> Bdf {
        self.bdf
    }

    /// The vendor id.
    // CEP:WHAT: Returns the record's vendor id.
    // CEP:WHY: Both match tiers compare it; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: driver matching tests in tests/pci_registry_tests.rs.
    pub const fn vendor(&self) -> u16 {
        self.vendor
    }

    /// The device id.
    // CEP:WHAT: Returns the record's device id.
    // CEP:WHY: The exact match tier compares it; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: driver matching tests in tests/pci_registry_tests.rs.
    pub const fn device_id(&self) -> u16 {
        self.device
    }

    /// The class identity.
    // CEP:WHAT: Returns the record's class identity.
    // CEP:WHY: The second match tier compares it; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: driver matching tests in tests/pci_registry_tests.rs.
    pub const fn class_code(&self) -> ClassCode {
        self.class
    }

    /// The decoded header layout.
    // CEP:WHAT: Returns the record's header layout.
    // CEP:WHY: Bridge records route to the bus-tree validator and endpoints to drivers; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: registry tests in tests/pci_registry_tests.rs.
    pub const fn header(&self) -> HeaderType {
        self.header
    }

    /// The decoded BAR set.
    // CEP:WHAT: Returns the record's decoded BAR set.
    // CEP:WHY: The MSI-X placement and the resource consumers read it; one accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Empty until the probe stage fills it.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: registry tests in tests/pci_registry_tests.rs.
    pub const fn bars(&self) -> BarSet {
        self.bars
    }
}

/// The bounded device registry over a caller-owned backing slice.
// CEP:WHAT: The bounded registry structure over caller backing.
// CEP:WHY: design.md 5.1 device registry and the kernel model's no-allocation rule (standards: caller-provided backing) need one store whose capacity is the caller's slice and whose uniqueness is enforced at insertion (CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: insert rejects duplicates and a full store transactionally; lookups fail closed with None; no panic path.
// CEP:ASSUMES: The backing is exclusively borrowed for the registry's lifetime (the borrow checker enforces single ownership); slots below the count always hold records (the insert invariant).
// CEP:COST: O(count) insert and find; the count is at most the backing length.
// CEP:EVIDENCE: registry tests in tests/pci_registry_tests.rs; proof_registry_bdf_unique.
// CEP:SECURITY: TM-1: duplicates rejected; TM-2: full-store and duplicate insertions mutate nothing.
pub struct DeviceRegistry<'a> {
    slots: &'a mut [Option<DeviceRecord>],
    count: usize,
}

impl<'a> DeviceRegistry<'a> {
    /// Builds a registry over a caller-owned backing slice.
    // CEP:WHAT: Constructs the registry over the backing slice.
    // CEP:WHY: The caller owns the memory (no heap in the kernel model); the constructor resets every slot so stale backing content cannot leak in (TM-2).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over any slice length (an empty backing accepts nothing, which insert reports as RegistryFull).
    // CEP:ASSUMES: The backing is exclusively borrowed for the registry's lifetime.
    // CEP:COST: O(backing length) to clear the slots once at construction.
    // CEP:EVIDENCE: registry tests in tests/pci_registry_tests.rs.
    pub fn new(slots: &'a mut [Option<DeviceRecord>]) -> Self {
        for slot in slots.iter_mut() {
            *slot = None;
        }
        Self { slots, count: 0 }
    }

    /// The number of registered devices.
    // CEP:WHAT: Returns the registry occupancy.
    // CEP:WHY: Capacity accounting and conservation proofs read it; paired with is_empty for the collection-shape contract.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: registry tests in tests/pci_registry_tests.rs; proof_registry_bdf_unique.
    pub const fn len(&self) -> usize {
        self.count
    }

    /// True when no device is registered.
    // CEP:WHAT: Reports registry emptiness.
    // CEP:WHY: Pairs with len for the collection-shape contract.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: registry tests in tests/pci_registry_tests.rs.
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Inserts one device, rejecting duplicates and a full store transactionally.
    // CEP:WHAT: Inserts one record with uniqueness and capacity enforcement.
    // CEP:WHY: design.md 5.1 device registry requires each discovered device registered exactly once; the duplicate scan keeps one physical function from shadowing another's binding, and the capacity check keeps the bounded store honest (CIV-REQ-009; TM-1).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns DuplicateDevice when the address is already registered and RegistryFull when the count equals the backing length; on either rejection the registry is byte-identical (transactional); total, never panics.
    // CEP:ASSUMES: The record's identity is untrusted-derived and already classified (TM-1); the address was validated by Bdf::new.
    // CEP:COST: O(count) duplicate scan plus O(1) store.
    // CEP:EVIDENCE: test_registry_insert_duplicate_full_and_driver_match; proof_registry_bdf_unique.
    // CEP:SECURITY: A duplicate cannot overwrite or extend a record; a full store drops nothing silently (TM-1/TM-2).
    pub fn insert(&mut self, record: DeviceRecord) -> Result<(), PciError> {
        if self.count == self.slots.len() {
            return Err(PciError::RegistryFull);
        }
        let mut index = 0;
        while index < self.count {
            let stored = self.slots[index];
            if stored.is_some_and(|stored| stored.bdf() == record.bdf()) {
                return Err(PciError::DuplicateDevice);
            }
            index += 1;
        }
        self.slots[self.count] = Some(record);
        self.count += 1;
        Ok(())
    }

    /// Finds the registered record for one address, when present.
    // CEP:WHAT: Resolves an address to its registered record.
    // CEP:WHY: The driver-binding stage and diagnostics look devices up by address; the lookup fails closed with None (CIV-REQ-009).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns None for an unknown address; total, never panics.
    // CEP:ASSUMES: none.
    // CEP:COST: O(count) scan.
    // CEP:EVIDENCE: registry tests in tests/pci_registry_tests.rs; proof_registry_bdf_unique.
    pub fn find(&self, bdf: Bdf) -> Option<&DeviceRecord> {
        let mut index = 0;
        while index < self.count {
            if let Some(record) = &self.slots[index] {
                if record.bdf() == bdf {
                    return Some(record);
                }
            }
            index += 1;
        }
        None
    }

    /// Returns the record at one registry position, when present.
    // CEP:WHAT: Reads the record at one position.
    // CEP:WHY: Ordered traversal of the registry (binding sweeps, diagnostics) needs positional access that fails closed out of range (TM-2).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns None for positions at or beyond the count.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: registry tests in tests/pci_registry_tests.rs.
    pub fn get(&self, index: usize) -> Option<&DeviceRecord> {
        if index >= self.count {
            return None;
        }
        self.slots[index].as_ref()
    }
}

/// One driver-matching rule: exact pair, or vendor plus class.
// CEP:WHAT: The driver rule structure for the two match tiers.
// CEP:WHY: design.md 5.1 driver matching binds by exact (vendor, device) pairs first and vendor-plus-class second; one rule type with an optional device id and optional class constraint expresses both tiers deterministically (CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: none; data structure; match_driver is the consumer.
// CEP:ASSUMES: A rule with no device id and no class constraint matches nothing (fail closed, documented); rule tables are caller-supplied kernel data.
// CEP:COST: O(1) construction; Copy type.
// CEP:EVIDENCE: driver matching tests in tests/pci_registry_tests.rs.
// CEP:SECURITY: The rule is kernel data; a wildcard-without-class rule fails closed rather than binding every device (TM-2 defensive contract).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DriverRule {
    vendor: u16,
    device: Option<u16>,
    class: Option<(u8, u8)>,
}

impl DriverRule {
    /// An exact (vendor, device) rule, optionally narrowed by class.
    // CEP:WHAT: Constructs an exact-pair rule.
    // CEP:WHY: The first match tier binds by the exact identity pair; the constructor names the tier at the construction site (design.md 5.1).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total constructor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: driver matching tests in tests/pci_registry_tests.rs.
    pub const fn exact(vendor: u16, device: u16) -> Self {
        Self {
            vendor,
            device: Some(device),
            class: None,
        }
    }

    /// An exact (vendor, device) rule narrowed by a class constraint.
    // CEP:WHAT: Constructs an exact-pair rule with a class requirement.
    // CEP:WHY: Some drivers bind one device id only in one class revision; the constructor keeps the narrowed exact tier expressible without exposing the fields (design.md 5.1 driver matching).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total constructor.
    // CEP:ASSUMES: The class pair is the base class and subclass.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: driver matching tests in tests/pci_registry_tests.rs.
    pub const fn exact_with_class(vendor: u16, device: u16, class: u8, subclass: u8) -> Self {
        Self {
            vendor,
            device: Some(device),
            class: Some((class, subclass)),
        }
    }

    /// A vendor plus class rule (device id is a wildcard).
    // CEP:WHAT: Constructs a vendor-plus-class rule.
    // CEP:WHY: The second match tier binds a vendor's class of devices; the constructor names the tier at the construction site (design.md 5.1).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total constructor.
    // CEP:ASSUMES: The class pair is the base class and subclass.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: driver matching tests in tests/pci_registry_tests.rs.
    pub const fn by_class(vendor: u16, class: u8, subclass: u8) -> Self {
        Self {
            vendor,
            device: None,
            class: Some((class, subclass)),
        }
    }
}

/// Matches one device against a rule table, deterministically.
///
/// Tier order: the first pass scans the table in order and returns the
/// index of the first exact rule (device id present, vendor equal,
/// device equal, and the rule's class constraint, if any, equal); the
/// second pass scans in order for the first vendor-plus-class rule
/// (device id absent, vendor equal, class constraint present and equal).
/// A rule with a wildcard device and no class constraint never matches,
/// so an over-broad rule cannot silently bind every device of a vendor.
// CEP:ID: CS-d87
// CEP:WHAT: Decides the driver binding for one record over the rule table.
// CEP:WHY: design.md 5.1 driver matching must be deterministic (the same device and table always bind the same driver) for the binding decision to be testable and provable; the two-pass exact-then-class order is the documented determinism (CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: Returns None when no rule matches; total over every record and table, never panics.
// CEP:ASSUMES: The record is untrusted-derived and already classified (TM-1); the rule table is caller-supplied kernel data.
// CEP:COST: O(rules) with one or two passes; no allocation, no state.
// CEP:EVIDENCE: test_registry_insert_duplicate_full_and_driver_match.
// CEP:SECURITY: The fail-closed wildcard rule keeps a forged or sloppy table from binding every device (TM-2).
pub fn match_driver(record: &DeviceRecord, rules: &[DriverRule]) -> Option<usize> {
    let mut index = 0;
    while index < rules.len() {
        let rule = rules[index];
        if let Some(device) = rule.device {
            if rule.vendor == record.vendor()
                && device == record.device_id()
                && rule_class_matches(rule, record)
            {
                return Some(index);
            }
        }
        index += 1;
    }
    index = 0;
    while index < rules.len() {
        let rule = rules[index];
        if let Some((class, subclass)) = rule.class {
            if rule.device.is_none()
                && rule.vendor == record.vendor()
                && class == record.class_code().class()
                && subclass == record.class_code().subclass()
            {
                return Some(index);
            }
        }
        index += 1;
    }
    None
}

/// Decides a rule's class constraint against one record (exact tier only).
// CEP:WHAT: Evaluates the optional class constraint for the exact tier.
// CEP:WHY: The exact tier's optional-constraint semantics (absent means unconstrained, present means exact base class and subclass) live in one helper; the class tier requires its constraint by construction, so the fail-closed wildcard rule stays fail-closed.
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate.
// CEP:ASSUMES: none.
// CEP:COST: O(1); one or two comparisons.
// CEP:EVIDENCE: driver matching tests in tests/pci_registry_tests.rs.
fn rule_class_matches(rule: DriverRule, record: &DeviceRecord) -> bool {
    match rule.class {
        Some((class, subclass)) => {
            class == record.class_code().class() && subclass == record.class_code().subclass()
        }
        None => true,
    }
}
