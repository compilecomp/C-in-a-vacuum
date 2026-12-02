// CEP:FILE: source/kernel/civ-vfs/src/path.rs
// CEP:WHAT: The lexical path model: the component grammar (separators, the leading root marker, dropped current-directory components, kept parent components), the bounded owned ParsedPath with component access and prefix tests, and the shared component-name validator used by the node store.
// CEP:WHY: design.md 6.2 names the path resolver and namespace manager as VFS framework components and 6.4 requires path traversal prevention; a total, panic-free grammar classifier with typed errors is the untrusted-input boundary every later layer (mount lookup, node resolution) builds on, and keeping the parent component unresolved here forces the resolver to apply the root barrier against the node tree instead of trusting lexical normalization (threat model TM-2: paths are untrusted).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: parse and validate_component return typed VfsError values (PathEmpty, PathTooLong, byte-alphabet arms, component arms) and never panic; accessors are total.
// CEP:ASSUMES: The grammar constants bound the model: paths at most MAX_PATH_BYTES bytes, at most MAX_COMPONENTS components after normalization, name components at most NAME_MAX bytes; the component alphabet is bytes above the control range except the separator and backslash; parent components are kept for the resolver (no lexical parent cancellation).
// CEP:COST: parse is O(path length) with one pass over the bytes and one component-split pass copying component bytes into the owned buffer; starts_with is O(prefix components); all other operations O(1); no allocation.
// CEP:EVIDENCE: Kani harness proof_path_parse_fail_closed in source/kernel/civ-vfs/src/proofs.rs (exact classification against an independent reference over bounded symbolic byte slices); the adversarial grammar matrix in tests/vfs_tests.rs.
// CEP:SECURITY: The parser is the primary untrusted-input boundary (TM-2): every byte is classified before any structure is built, NUL and control bytes are rejected so paths stay C-string-safe for downstream consumers, and empty components are rejected so the separator cannot smuggle structure.

//! Lexical path parsing over caller byte slices.

use crate::error::VfsError;

/// The maximum path length in bytes the model accepts.
// CEP:WHAT: The path length bound constant.
// CEP:WHY: Standards Law 7 (no unnamed numbers): the bound must be a named constant at every use site, and the proof and test bounds cite it.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The bound is a model constant, not a tunable; the Kani harness bounds are smaller and declared per harness.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: test_path_parse_rejects_adversarial_grammar length-bound arm; Kani harness proof_path_parse_fail_closed.
pub const MAX_PATH_BYTES: usize = 128;

/// The maximum component count after normalization the model accepts.
// CEP:WHAT: The component count bound constant.
// CEP:WHY: One named bound keeps the fixed component arrays sized and the overflow arm nameable.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Fixed-size backing arrays (no allocation) require a closed bound.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: test_path_parse_rejects_adversarial_grammar count-bound arm.
pub const MAX_COMPONENTS: usize = 16;

/// The maximum name-component length in bytes the model accepts.
// CEP:WHAT: The name-component length bound constant.
// CEP:WHY: The node name arrays and the component length fields are sized by this bound; the rejection arm is ComponentTooLong.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Same value governs paths and node names so the resolver can compare without re-sizing.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: test_path_parse_rejects_adversarial_grammar name-length arm; node name tests.
pub const NAME_MAX: usize = 32;

/// The NUL byte, rejected everywhere in paths and names.
// CEP:WHAT: The NUL byte constant.
// CEP:WHY: Paths that cross into C-string consumers must never contain NUL; one named constant marks the rejection.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: test_path_parse_rejects_adversarial_grammar NullByte arm.
pub const NUL_BYTE: u8 = 0;

/// The highest control byte (all bytes at or below it are controls).
// CEP:WHAT: The control-range ceiling constant.
// CEP:WHY: Control bytes in names are escape-shaped input the grammar rejects (InvalidEscape); the ceiling is the named boundary.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: NUL is below the ceiling and is classified first (NullByte), so the ceiling only classifies nonzero controls.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: test_path_parse_rejects_adversarial_grammar InvalidEscape arm.
pub const CONTROL_LIMIT: u8 = 0x1F;

/// The backslash byte, rejected as an escape attempt.
// CEP:WHAT: The backslash byte constant.
// CEP:WHY: The grammar defines no escape sequences, so a backslash is rejected rather than silently repurposed (design.md 6.4 malformed input handling).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: test_path_parse_rejects_adversarial_grammar InvalidEscape arm.
pub const BACKSLASH_BYTE: u8 = 0x5C;

/// The delete byte, rejected as a control.
// CEP:WHAT: The delete-byte constant.
// CEP:WHY: Delete is a control byte outside the low range; rejecting it keeps the component alphabet explicit.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: test_path_parse_rejects_adversarial_grammar InvalidEscape arm.
pub const DEL_BYTE: u8 = 0x7F;

/// The component separator byte.
// CEP:WHAT: The separator byte constant.
// CEP:WHY: The separator is structural, never part of a component; one constant marks it.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: the grammar matrix across tests/vfs_tests.rs.
pub const PATH_SEPARATOR: u8 = b'/';

/// The current-directory component bytes, dropped during normalization.
// CEP:WHAT: The current-directory marker constant.
// CEP:WHY: The grammar drops the marker instead of storing it, so normalized paths never carry it.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: the canonical-equality assertion in test_path_parse_rejects_adversarial_grammar.
pub const CURRENT_DIR: &[u8] = b".";

/// The parent-directory component bytes, kept as a Parent component for the resolver.
// CEP:WHAT: The parent-directory marker constant.
// CEP:WHY: Parent components are semantic input to the resolver's root barrier, so the parser keeps them instead of cancelling lexically (design.md 6.4 path traversal prevention).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: test_resolver_traversal_attack_dotdot_chain_blocked.
pub const PARENT_DIR: &[u8] = b"..";

/// The classification of one normalized path component.
///
/// `Name` components carry bytes matched against node names; `Parent`
/// components are the traversal markers the resolver applies against the
/// node tree with the mount-root barrier.
// CEP:WHAT: The component classification enum.
// CEP:WHY: Separating name matching from parent traversal keeps the two resolver behaviors disjoint and typed.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type.
// CEP:ASSUMES: none.
// CEP:COST: O(1); fieldless enum.
// CEP:EVIDENCE: resolver tests across tests/vfs_tests.rs.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ComponentKind {
    /// A name component matched against node names.
    Name,
    /// A parent marker resolved against parent links by the resolver.
    Parent,
}

/// One borrowed view of a normalized path component.
// CEP:WHAT: The borrowed component view (kind plus bytes).
// CEP:WHY: Callers iterate components without copying; the lifetime ties the bytes to the owning ParsedPath.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type.
// CEP:ASSUMES: Parent components carry an empty byte slice (their meaning is the kind, not bytes).
// CEP:COST: O(1); a discriminant and a fat pointer.
// CEP:EVIDENCE: component equality assertions in the mount lookup tests.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PathComponent<'a> {
    /// The component classification.
    pub kind: ComponentKind,
    /// The component bytes; empty for Parent components.
    pub bytes: &'a [u8],
}

/// A parsed, normalized, absolute-or-relative path.
///
/// The structure owns its component bytes in a fixed buffer (no
/// allocation), so a `ParsedPath` is self-contained and can be stored in
/// the mount table. Normalization drops current-directory components and
/// keeps parent components; equality is over the normalized form, so
/// `/a/./b` and `/a/b` compare equal. The documented grammar, in the
/// order the parser checks it:
///
/// 1. An empty input path fails with [`VfsError::PathEmpty`].
/// 2. An input longer than `MAX_PATH_BYTES` fails with
///    [`VfsError::PathTooLong`].
/// 3. The byte scan classifies the first offending byte left to right:
///    NUL fails with [`VfsError::NullByte`]; any other control, the
///    backslash, or the delete byte fails with
///    [`VfsError::InvalidEscape`].
/// 4. A trailing separator on a path longer than one byte fails with
///    [`VfsError::EmptyComponent`] (a separator must bound a component on
///    both sides unless it is the leading root marker).
/// 5. The component split classifies each component in order: an empty
///    component fails with [`VfsError::EmptyComponent`]; the
///    current-directory marker is dropped; a name component longer than
///    `NAME_MAX` fails with [`VfsError::ComponentTooLong`]; the count
///    exceeding `MAX_COMPONENTS` fails with
///    [`VfsError::TooManyComponents`].
///
/// A single leading separator marks the root (the path is absolute) and
/// is not a component; the pure root path is the absolute path with zero
/// components. Parent components count toward the component bound.
// CEP:WHAT: The owned normalized path structure.
// CEP:WHY: design.md 6.2 requires a namespace manager and path resolver; the normalized owned form is the value both consume, and owning the bytes in a fixed buffer keeps the model allocation-free while mount prefixes are stored by value.
// CEP:STATUS: complete
// CEP:FAILURE: Construction happens only through parse, which returns typed grammar errors and leaves no partial value observable.
// CEP:ASSUMES: Component bytes total at most MAX_PATH_BYTES (guaranteed: normalization copies a subset of the accepted input); unused buffer bytes stay zero so derived equality is canonical.
// CEP:COST: Copy of at most MAX_PATH_BYTES bytes per clone; component access O(1); the structure is roughly 230 bytes.
// CEP:EVIDENCE: Kani harness proof_path_parse_fail_closed; the grammar matrix and canonical-equality assertions in tests/vfs_tests.rs.
// CEP:SECURITY: The parser is the untrusted-input boundary (TM-2); no byte enters the structure without classification.
#[derive(Clone, Copy, Debug)]
pub struct ParsedPath {
    absolute: bool,
    count: usize,
    total: usize,
    bytes: [u8; MAX_PATH_BYTES],
    starts: [u8; MAX_COMPONENTS],
    lens: [u8; MAX_COMPONENTS],
    kinds: [ComponentKind; MAX_COMPONENTS],
}

impl ParsedPath {
    /// The pure root path: absolute, zero components.
    ///
    /// This is the prefix of the root mount that coexists with every
    /// other mount and the walk start for resolution from the namespace
    /// root.
    // CEP:WHAT: Constructs the pure root path.
    // CEP:WHY: The mount table needs the root prefix as a value; a const constructor keeps the canonical form in one place.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The returned path is absolute with zero components, exactly the parse of the lone separator, so is_root holds of it.
    // CEP:COST: compile-time constant fold.
    // CEP:EVIDENCE: the canonical-equality assertion in test_path_parse_rejects_adversarial_grammar; the root-mount insert in every resolver scenario.
    #[inline]
    pub const fn root() -> Self {
        let mut parsed = Self::empty();
        parsed.absolute = true;
        parsed
    }

    /// Parses a caller byte slice under the documented grammar.
    ///
    /// Accepts exactly the inputs the grammar accepts (the harness
    /// `proof_path_parse_fail_closed` pins this against an independent
    /// reference) and classifies every rejection with the documented
    /// arm. Normalization drops current-directory components and keeps
    /// parent components as [`ComponentKind::Parent`].
    // CEP:ID: CS-d161
    // CEP:WHAT: Parses a caller byte slice into a normalized owned path with the documented grammar and check order.
    // CEP:WHY: design.md 6.2 path resolution and 6.4 path traversal prevention both start at a typed, total grammar classifier; this function is the only construction path into ParsedPath, so no unvalidated byte can reach the mount table or resolver (threat model TM-2: paths are untrusted caller input).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns PathEmpty, PathTooLong, NullByte, InvalidEscape, EmptyComponent, ComponentTooLong, or TooManyComponents in the documented check order; never panics; no partial value escapes.
    // CEP:ASSUMES: The input length is the caller's slice length; the model bounds are the grammar constants; the check order is part of the contract (the reference in the proof and the tests pin it).
    // CEP:COST: O(path length): one byte-classification pass, one trailing-separator check, and one component split that copies component bytes into the owned buffer; no allocation.
    // CEP:EVIDENCE: Kani harness proof_path_parse_fail_closed (bounded symbolic byte slices, exact classification); test_path_parse_rejects_adversarial_grammar.
    // CEP:SECURITY: Untrusted input boundary: every byte is classified (NUL, control, backslash, delete, separator) before any structure is built, and empty components are rejected so separators cannot smuggle structure (TM-2).
    pub fn parse(path: &[u8]) -> Result<Self, VfsError> {
        if path.is_empty() {
            return Err(VfsError::PathEmpty);
        }
        if path.len() > MAX_PATH_BYTES {
            return Err(VfsError::PathTooLong);
        }
        for byte in path {
            if *byte == NUL_BYTE {
                return Err(VfsError::NullByte);
            }
            if is_reject_byte(*byte) {
                return Err(VfsError::InvalidEscape);
            }
        }
        if path.len() > 1 && path[path.len() - 1] == PATH_SEPARATOR {
            return Err(VfsError::EmptyComponent);
        }
        let mut parsed = Self::empty();
        let mut cursor = 0;
        if path[0] == PATH_SEPARATOR {
            parsed.absolute = true;
            cursor = 1;
        }
        while cursor < path.len() {
            let end = match path[cursor..]
                .iter()
                .position(|byte| *byte == PATH_SEPARATOR)
            {
                Some(offset) => cursor + offset,
                None => path.len(),
            };
            let component = &path[cursor..end];
            if component.is_empty() {
                return Err(VfsError::EmptyComponent);
            }
            if component != CURRENT_DIR {
                let kind = if component == PARENT_DIR {
                    ComponentKind::Parent
                } else {
                    ComponentKind::Name
                };
                if kind == ComponentKind::Name && component.len() > NAME_MAX {
                    return Err(VfsError::ComponentTooLong);
                }
                if parsed.count == MAX_COMPONENTS {
                    return Err(VfsError::TooManyComponents);
                }
                if kind == ComponentKind::Name {
                    let start = parsed.total;
                    parsed.bytes[start..start + component.len()].copy_from_slice(component);
                    parsed.starts[parsed.count] = start as u8;
                    parsed.lens[parsed.count] = component.len() as u8;
                } else {
                    parsed.starts[parsed.count] = 0;
                    parsed.lens[parsed.count] = 0;
                }
                parsed.kinds[parsed.count] = kind;
                parsed.count += 1;
                parsed.total += component.len();
            }
            cursor = end + 1;
        }
        Ok(parsed)
    }

    /// True when the path carries the leading root marker.
    // CEP:WHAT: Reports whether the path is absolute.
    // CEP:WHY: Mount lookup and insertion require absolute paths; the flag is the grammar's leading-root decision.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one boolean load.
    // CEP:EVIDENCE: mount lookup tests (NotAbsolute arm) and the absolute-flag assertion in proof_path_parse_fail_closed.
    #[inline]
    pub const fn is_absolute(&self) -> bool {
        self.absolute
    }

    /// The component count after normalization.
    // CEP:WHAT: Returns the normalized component count.
    // CEP:WHY: Mount matching and resolver bounds consume the count; the accessor keeps the field private.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The count is at most MAX_COMPONENTS by construction.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: the sub-path offset assertions in test_mount_lookup_selects_longest_prefix_exactly.
    #[inline]
    pub const fn component_count(&self) -> usize {
        self.count
    }

    /// True when the path is the pure root: absolute with zero components.
    // CEP:WHAT: Reports whether the path is the pure root.
    // CEP:WHY: The root mount prefix and the root barrier both test this exact form; one predicate keeps the definition in one place.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate.
    // CEP:ASSUMES: A relative zero-component path (the parse of the lone current-directory marker) is not the root.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: mount insertion nesting tests (the root coexistence rule).
    #[inline]
    pub const fn is_root(&self) -> bool {
        self.absolute && self.count == 0
    }

    /// The component at `index`, or None when the index is out of range.
    // CEP:WHAT: Borrows one normalized component by index.
    // CEP:WHY: Mount prefix matching, resolver walking, and tests iterate components without copying; the Option keeps the accessor total.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; returns None for indices at or above component_count.
    // CEP:ASSUMES: Parent components carry an empty byte slice.
    // CEP:COST: O(1); two array reads and one slice borrow.
    // CEP:EVIDENCE: component equality assertions across the mount and resolver tests.
    pub fn component(&self, index: usize) -> Option<PathComponent<'_>> {
        if index >= self.count {
            return None;
        }
        let start = self.starts[index] as usize;
        let len = self.lens[index] as usize;
        Some(PathComponent {
            kind: self.kinds[index],
            bytes: &self.bytes[start..start + len],
        })
    }

    /// True when `prefix` is a component-wise prefix of this path.
    ///
    /// The test is over the normalized component lists only (the
    /// absolute flags are not compared); mount code checks absoluteness
    /// separately. The empty component list is a prefix of every list.
    // CEP:WHAT: Decides component-wise prefix containment.
    // CEP:WHY: Mount lookup and the nesting rule both reduce to this one relation; keeping it component-wise (not byte-wise) makes the root prefix (zero components) the universal match by construction.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate.
    // CEP:ASSUMES: Both paths are parse results; the comparison is kind-and-bytes per component.
    // CEP:COST: O(prefix component count) with O(1) per comparison; no allocation.
    // CEP:EVIDENCE: Kani harness proof_mount_longest_prefix; the nesting and lookup tests.
    // CEP:SECURITY: The relation is pure; no caller state is disclosed (design.md CIV-REQ-009).
    pub fn starts_with(&self, prefix: &ParsedPath) -> bool {
        if prefix.count > self.count {
            return false;
        }
        for index in 0..prefix.count {
            if self.component(index) != prefix.component(index) {
                return false;
            }
        }
        true
    }

    /// Validates a candidate node name against the component grammar.
    ///
    /// A legal name is a non-empty, non-marker component: not the
    /// current-directory or parent marker, at most `NAME_MAX` bytes, and
    /// containing no rejected byte.
    // CEP:ID: CS-d162
    // CEP:WHAT: Validates a node name under the shared component grammar with typed rejections.
    // CEP:WHY: design.md 6.2 requires an inode/object model behind the VFS; the node store is caller-provided untrusted data (TM-2), so the constructor gates names through the same grammar the path parser enforces, keeping names and path components one alphabet.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidName (empty or marker name), ComponentTooLong, NullByte, or InvalidEscape; never panics.
    // CEP:ASSUMES: The caller passes the candidate name bytes; marker names are rejected because path components classify them as dropped or parent semantics, making such nodes unreachable by resolution.
    // CEP:COST: O(name length) with one pass; no allocation.
    // CEP:EVIDENCE: node-name arms in test_resolver_rejects_forged_indices_and_cycles; the grammar matrix.
    // CEP:SECURITY: Untrusted caller data at the node-store boundary (TM-2): the same byte classifier as paths, so a name cannot smuggle NUL, controls, or markers.
    pub fn validate_component(name: &[u8]) -> Result<(), VfsError> {
        if name.is_empty() || name == CURRENT_DIR || name == PARENT_DIR {
            return Err(VfsError::InvalidName);
        }
        if name.len() > NAME_MAX {
            return Err(VfsError::ComponentTooLong);
        }
        let offender = name
            .iter()
            .copied()
            .find(|byte| *byte == NUL_BYTE || is_reject_byte(*byte));
        if let Some(byte) = offender {
            if byte == NUL_BYTE {
                return Err(VfsError::NullByte);
            }
            return Err(VfsError::InvalidEscape);
        }
        Ok(())
    }

    /// The zeroed internal form used by parse and root.
    // CEP:WHAT: Constructs the zeroed internal form.
    // CEP:WHY: Both construction paths start from the canonical zero state so unused buffer bytes are deterministic and derived equality is canonical.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Zeroed kinds mean Name; every read path checks count first.
    // CEP:COST: compile-time fold.
    // CEP:EVIDENCE: derived PartialEq usage across the tests.
    const fn empty() -> Self {
        Self {
            absolute: false,
            count: 0,
            total: 0,
            bytes: [0; MAX_PATH_BYTES],
            starts: [0; MAX_COMPONENTS],
            lens: [0; MAX_COMPONENTS],
            kinds: [ComponentKind::Name; MAX_COMPONENTS],
        }
    }
}

impl PartialEq for ParsedPath {
    // CEP:WHAT: Compares two paths over the normalized form.
    // CEP:WHY: Equality must be canonical (dropped markers do not distinguish paths) for the mount duplicate check and the tests; comparing the used prefix of every field (not the raw arrays) makes the semantics explicit.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate.
    // CEP:ASSUMES: Zeroed unused bytes make the field-wise comparison equal to the semantic comparison.
    // CEP:COST: O(component count).
    // CEP:EVIDENCE: the canonical-equality assertion in test_path_parse_rejects_adversarial_grammar.
    fn eq(&self, other: &Self) -> bool {
        self.absolute == other.absolute
            && self.count == other.count
            && (0..self.count).all(|index| self.component(index) == other.component(index))
    }
}

impl Eq for ParsedPath {}

/// Reports whether a byte is rejected by the component alphabet.
// CEP:WHAT: Classifies one byte against the component alphabet's rejection set.
// CEP:WHY: The parser, the name validator, and the proof reference share one named predicate over the same constants; NUL is classified by the caller first (NullByte arm), so the predicate may include it harmlessly.
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate.
// CEP:ASSUMES: The alphabet is the documented grammar constant set.
// CEP:COST: O(1); two comparisons.
// CEP:EVIDENCE: Kani harness proof_path_parse_fail_closed (the reference re-derives the set from the same constants).
pub(crate) fn is_reject_byte(byte: u8) -> bool {
    byte <= CONTROL_LIMIT || byte == BACKSLASH_BYTE || byte == DEL_BYTE
}
