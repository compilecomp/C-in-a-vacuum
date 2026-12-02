// CEP:FILE: source/kernel/civ-syscall/src/args.rs
// CEP:WHAT: The per-operation argument validators: the CallerArgs raw-word structure, the user address window constants, and the total validators for arity, descriptor bounds, pointer/length window pairs, alignment, page mapping shapes, and bounded counts.
// CEP:WHY: design.md 12.4 makes the syscall ABI the contract user requests arrive through and threat model TM-2 makes every argument word untrusted; validating the words per operation before any kernel state is touched is the fail-closed boundary that keeps a malicious caller from smuggling kernel pointers, wrapping ranges, zero lengths, oversized counts, or forged descriptors into an operation.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: every validator is total over its input domain and returns a typed SyscallError arm on rejection (never a panic); the rejection order is documented per validator so the classification is deterministic and provable exact.
// CEP:ASSUMES: The user address window is the lower canonical half [0, USER_TOP) with the kernel half at and above KERNEL_BASE (x86-64 canonical layout; the hardware port of ticket CEP-146 owns the per-platform values); buffers are eight-byte aligned and mappings page-aligned with page-multiple lengths (the model contract whose relaxation belongs to the CEP-148 ABI policy); descriptor validity beyond the value bound is delegated to the integration's validator (ticket CEP-147); the argument window is four words a0..a3.
// CEP:COST: O(1) per validator: a fixed number of comparisons and one checked addition per pointer/length pair; no loops, no allocation, no memory access beyond the argument words.
// CEP:EVIDENCE: adversarial matrix in source/kernel/civ-syscall/tests/syscall_tests.rs covering every validation arm; Kani harness proof_pointer_length_validation_exact over bounded symbolic (pointer, length) pairs with boundary anchors.
// CEP:SECURITY: Every argument word is untrusted (threat model TM-2: malicious caller with arbitrary arguments); no word is used as an index, dereference, or authority here, only classified.

//! Per-operation argument validation over the raw syscall words.

use crate::error::SyscallError;
use crate::number::Op;

/// The exclusive top of the user canonical window: `2^47`.
// CEP:WHAT: The user address window ceiling constant.
// CEP:WHY: Every pointer/length validation needs one named bound for the user half; the value is the x86-64 four-level user limit (the per-platform fact the CEP-146 hardware port owns).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The platform is x86-64 style canonical addressing.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: window assertions across tests/syscall_tests.rs; proof_pointer_length_validation_exact.
pub const USER_TOP: u64 = 0x0000_8000_0000_0000;

/// The inclusive base of the kernel canonical half: `2^64 - 2^47`.
// CEP:WHAT: The kernel-half base constant.
// CEP:WHY: Pointers at or above this value name kernel memory and must reject as BadPointer before any length is considered; the named constant keeps the boundary explicit (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The canonical hole [USER_TOP, KERNEL_BASE) is the NonCanonical range.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: kernel-pointer assertions in tests/syscall_tests.rs.
pub const KERNEL_BASE: u64 = 0xFFFF_8000_0000_0000;

/// The buffer alignment requirement: eight bytes.
// CEP:WHAT: The buffer pointer alignment constant.
// CEP:WHY: The modeled ABI requires word-aligned buffers so the validation is exact and cheap; relaxing it is a CEP-148 compatibility-policy decision, not a silent change.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Power of two.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: alignment assertions in tests/syscall_tests.rs.
pub const BUF_ALIGNMENT: u64 = 8;

/// The mapping alignment requirement: one page.
// CEP:WHAT: The page size constant of the mapping validators.
// CEP:WHY: MapMemory and UnmapMemory addresses must be page-aligned and lengths page-multiple; the value matches the kernel page model (civ-vmm) and the hardware port of ticket CEP-146.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Power of two; equal to the kernel page size.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: mapping-shape assertions in tests/syscall_tests.rs.
pub const PAGE_ALIGNMENT: u64 = 4096;

/// The page-offset mask derived from the page size.
// CEP:WHAT: The mask classifying non-page-multiple lengths and unaligned addresses.
// CEP:WHY: One derived constant keeps the multiple-of-page test a single mask operation.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Derived as PAGE_ALIGNMENT minus one.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: mapping-shape assertions in tests/syscall_tests.rs.
pub const PAGE_OFFSET_MASK: u64 = PAGE_ALIGNMENT - 1;

/// The descriptor value bound: the descriptor must fit the u32 index
/// space.
// CEP:WHAT: The descriptor value ceiling constant.
// CEP:WHY: Descriptor handles are packed-generation values in a u32 index space (the civ-vfs descriptor model); the bound is checked here and the packed-generation validity is delegated to the integration validator (ticket CEP-147).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Descriptor indices fit u32.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: descriptor rejection assertions in tests/syscall_tests.rs.
pub const FD_VALUE_MAX: u64 = 0xFFFF_FFFF;

/// The path length bound for `Open`.
// CEP:WHAT: The open-path length ceiling constant.
// CEP:WHY: The VFS path grammar (civ-vfs) bounds path lengths; the syscall layer rejects over-length paths at the ABI so the resolver never sees an unbounded length (threat model TM-2).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Matches the VFS MAX_PATH_BYTES policy (ticket CEP-147 keeps them in agreement).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: path-length rejection in tests/syscall_tests.rs.
pub const PATH_LEN_MAX: u64 = 4096;

/// The spawn argument-count bound.
// CEP:WHAT: The spawn arg-count ceiling constant.
// CEP:WHY: The modeled entry table is bounded so the spawn request cannot claim an unbounded argument block (threat model TM-2); the real process-manager backing is ticket CEP-147.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Model bound; the process manager may tighten it.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: count-bound assertions in tests/syscall_tests.rs.
pub const SPAWN_ARG_MAX: u64 = 64;

/// The raw argument words of one syscall request.
///
/// The ring-0 entry (ticket CEP-146) fills this from the registers:
/// `number` is the syscall number, `a0..a3` the at-most-four argument
/// words, and `word_count` how many words the caller actually passed.
/// Per-operation layout:
///
/// | Op | a0 | a1 | a2 |
/// |---|---|---|---|
/// | Read | fd | buffer ptr | length |
/// | Write | fd | buffer ptr | length |
/// | Open | path ptr | path length | flags (raw, unvalidated in the model) |
/// | Close | fd | - | - |
/// | MapMemory | address | length | - |
/// | UnmapMemory | address | length | - |
/// | Spawn | entry-table ptr | arg count | - |
/// | Exit | exit code (raw) | - | - |
/// | SendIpc | channel (raw) | buffer ptr | length |
/// | RecvIpc | channel (raw) | buffer ptr | capacity |
/// | Yield | - | - | - |
// CEP:WHAT: The raw syscall argument word structure.
// CEP:WHY: The ABI's argument window must be one flat, allocation-free value the entry gate can marshal into and the validators can classify; a struct of raw words (not typed fields) keeps the trust boundary explicit: every field is untrusted until a validator says otherwise (threat model TM-2).
// CEP:STATUS: complete
// CEP:FAILURE: none; the structure is plain data and every method is total.
// CEP:ASSUMES: The word window is four words; word_count may exceed the window (it then fails every operation's arity check, which tops out at three words).
// CEP:COST: Copy type of five u64 words and one u32; no drop glue.
// CEP:EVIDENCE: construction across the adversarial matrix in tests/syscall_tests.rs.
// CEP:SECURITY: All fields are untrusted caller data (threat model TM-2); no field is an authority.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Default)]
pub struct CallerArgs {
    /// The raw syscall number.
    pub number: u64,
    /// The first argument word.
    pub a0: u64,
    /// The second argument word.
    pub a1: u64,
    /// The third argument word.
    pub a2: u64,
    /// The fourth argument word.
    pub a3: u64,
    /// How many argument words the caller passed.
    pub word_count: u32,
}

/// Validates the argument words for one operation.
///
/// Checks the exact wire arity first, then the operation's argument
/// shape: descriptor bounds plus the delegate verdict for Read, Write,
/// and Close; the user window, alignment, nonzero length, and
/// range-fit for pointer/length pairs; the page shape for mappings;
/// the bounded nonzero count for Spawn. Open validates the path
/// pointer/length pair plus the path bound and leaves flags raw (the
/// flags grammar belongs to the CEP-147 backing). Exit and Yield have
/// no argument checks beyond arity.
// CEP:ID: CS-d242
// CEP:WHAT: Runs the per-operation argument validators over the raw words after the arity gate.
// CEP:WHY: design.md 12.4 requires the ABI to validate what it accepts and threat model TM-2 requires every raw word classified before use; one total per-op dispatch of validators (arity first, so no short or long argument list reaches a shape check) replaces per-caller trust of argument words.
// CEP:STATUS: complete
// CEP:FAILURE: returns a typed SyscallError for the first failing check in the documented order (arity, then the operation's shape checks in the order each sub-validator documents); never panics.
// CEP:ASSUMES: The operation code comes from the number registry (dispatch classifies first); fd_valid is the integration's packed-generation descriptor validator (ticket CEP-147) and is treated as an oracle, not untrusted input.
// CEP:COST: O(1); one arity comparison plus at most one sub-validator chain of comparisons and one checked addition; no loops, no allocation.
// CEP:EVIDENCE: the adversarial matrix in tests/syscall_tests.rs covers every rejection arm through this function; the dispatch harnesses in proofs.rs and proofs_audit.rs run it behind dispatch.
// CEP:SECURITY: The argument words are untrusted (threat model TM-2); the validator only classifies them and touches no kernel state.
pub fn validate(op: Op, args: &CallerArgs, fd_valid: fn(u64) -> bool) -> Result<(), SyscallError> {
    if args.word_count != op.arity() {
        return Err(SyscallError::BadArity);
    }
    match op {
        Op::Read | Op::Write => {
            validate_fd(args.a0, fd_valid)?;
            validate_ptr_len(args.a1, args.a2, BUF_ALIGNMENT)
        }
        Op::Open => {
            validate_ptr_len(args.a0, args.a1, BUF_ALIGNMENT)?;
            validate_count(args.a1, PATH_LEN_MAX)
        }
        Op::Close => validate_fd(args.a0, fd_valid),
        Op::MapMemory | Op::UnmapMemory => validate_map(args.a0, args.a1),
        Op::Spawn => {
            validate_ptr(args.a0, BUF_ALIGNMENT)?;
            validate_count(args.a1, SPAWN_ARG_MAX)
        }
        Op::Exit | Op::Yield => Ok(()),
        Op::SendIpc | Op::RecvIpc => validate_ptr_len(args.a1, args.a2, BUF_ALIGNMENT),
    }
}

/// Validates one descriptor argument against the bound and the
/// delegate.
// CEP:ID: CS-d244
// CEP:WHAT: Checks a descriptor word for u32 fit and delegate acceptance.
// CEP:WHY: The packed-generation descriptor validity lives in the descriptor table (civ-vfs, ticket CEP-147), so the ABI layer bounds the value and delegates the generation check; both rejections are the same typed FdInvalid so the caller learns only the class (CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: returns FdInvalid when the word exceeds FD_VALUE_MAX or the delegate rejects it; never panics.
// CEP:ASSUMES: fd_valid is a total predicate from the integration.
// CEP:COST: O(1); one comparison plus one delegate call.
// CEP:EVIDENCE: descriptor rejection assertions in tests/syscall_tests.rs.
// CEP:SECURITY: A forged descriptor is untrusted input (threat model TM-2); the delegate is the authority.
#[inline]
pub fn validate_fd(fd: u64, fd_valid: fn(u64) -> bool) -> Result<(), SyscallError> {
    if fd > FD_VALUE_MAX || !fd_valid(fd) {
        return Err(SyscallError::FdInvalid);
    }
    Ok(())
}

/// Validates a (pointer, length) pair against the user window.
///
/// The documented rejection order: a kernel-half pointer rejects as
/// `BadPointer`; a pointer in the canonical hole as `NonCanonical`; a
/// zero length as `BadLength`; an unaligned pointer as `BadAlignment`;
/// a `pointer + length` sum that wraps the u64 or leaves the user
/// window as `BadLength`. Acceptance is exactly: user-window pointer,
/// aligned, nonzero length, and end sum at or below `USER_TOP`.
// CEP:ID: CS-d243
// CEP:WHAT: Classifies a (pointer, length) pair against the user window, alignment, and wrap rules.
// CEP:WHY: Threat model TM-2 gives the caller arbitrary pointer and length words; this total classifier (Kani harness proof_pointer_length_validation_exact pins the exact iff over bounded symbolic pairs with boundary anchors) is the boundary that keeps kernel pointers, hole pointers, zero lengths, and wrapping ranges out of every buffer operation.
// CEP:STATUS: complete
// CEP:FAILURE: returns the typed arm of the first failing rule in the documented order; never panics and never performs the addition that would wrap (checked_add).
// CEP:ASSUMES: The window is [0, USER_TOP) for pointers with end sums allowed up to USER_TOP inclusive (one-past-the-end); the alignment argument is a power of two.
// CEP:COST: O(1); at most five comparisons and one checked addition; no loops, no allocation.
// CEP:EVIDENCE: adversarial matrix in tests/syscall_tests.rs; Kani harness proof_pointer_length_validation_exact.
// CEP:SECURITY: The pointer and length are untrusted words (threat model TM-2); classification only, no dereference.
pub fn validate_ptr_len(ptr: u64, len: u64, alignment: u64) -> Result<(), SyscallError> {
    if ptr >= KERNEL_BASE {
        return Err(SyscallError::BadPointer);
    }
    if ptr >= USER_TOP {
        return Err(SyscallError::NonCanonical);
    }
    if len == 0 {
        return Err(SyscallError::BadLength);
    }
    if ptr & (alignment - 1) != 0 {
        return Err(SyscallError::BadAlignment);
    }
    match ptr.checked_add(len) {
        None => Err(SyscallError::BadLength),
        Some(end) => {
            if end > USER_TOP {
                Err(SyscallError::BadLength)
            } else {
                Ok(())
            }
        }
    }
}

/// Validates a bare pointer (window and alignment) with no length.
// CEP:WHAT: Classifies a pointer word against the user window and an alignment.
// CEP:WHY: The Spawn entry-table pointer has a bounded count, not a length pair; the same window and alignment rules must apply so no kernel or hole pointer enters the spawn path (threat model TM-2).
// CEP:STATUS: complete
// CEP:FAILURE: returns BadPointer, NonCanonical, or BadAlignment in the documented window-then-alignment order; never panics.
// CEP:ASSUMES: The alignment argument is a power of two.
// CEP:COST: O(1); at most three comparisons and one mask.
// CEP:EVIDENCE: spawn pointer rejections in tests/syscall_tests.rs.
// CEP:SECURITY: Untrusted word classification only (threat model TM-2).
#[inline]
pub fn validate_ptr(ptr: u64, alignment: u64) -> Result<(), SyscallError> {
    if ptr >= KERNEL_BASE {
        return Err(SyscallError::BadPointer);
    }
    if ptr >= USER_TOP {
        return Err(SyscallError::NonCanonical);
    }
    if ptr & (alignment - 1) != 0 {
        return Err(SyscallError::BadAlignment);
    }
    Ok(())
}

/// Validates a mapping (address, length) pair: the pointer/length
/// window rules at page alignment plus the page-multiple length rule.
// CEP:WHAT: Classifies a mapping request against the page shape and the user window.
// CEP:WHY: MapMemory and UnmapMemory feed the virtual memory manager (ticket CEP-147); the ABI requires page-aligned addresses and page-multiple lengths so partial pages cannot be requested, and the window rules so kernel ranges cannot be named (threat model TM-2).
// CEP:STATUS: complete
// CEP:FAILURE: returns the typed arm of the first failing rule (window and wrap first, then the page-multiple length rule as BadLength); never panics.
// CEP:ASSUMES: PAGE_ALIGNMENT is the kernel page size.
// CEP:COST: O(1); the pointer/length chain plus one mask test.
// CEP:EVIDENCE: mapping-shape assertions in tests/syscall_tests.rs.
// CEP:SECURITY: Untrusted words classified only; no mapping side effect lives here.
#[inline]
pub fn validate_map(addr: u64, len: u64) -> Result<(), SyscallError> {
    validate_ptr_len(addr, len, PAGE_ALIGNMENT)?;
    if len & PAGE_OFFSET_MASK != 0 {
        return Err(SyscallError::BadLength);
    }
    Ok(())
}

/// Validates a count: nonzero and at or below the bound.
// CEP:ID: CS-d245
// CEP:WHAT: Classifies a count word as zero, over-bound, or in range.
// CEP:WHY: design.md 12.4 ABI discipline: bounded counts (Open path length, Spawn argument count) keep request sizes total and predictable; one shared validator keeps the nonzero-plus-max rule stated once instead of per call site (threat model TM-2).
// CEP:STATUS: complete
// CEP:FAILURE: returns BadLength for a zero count or a count above the bound; never panics.
// CEP:ASSUMES: The bound is a per-operation ABI constant.
// CEP:COST: O(1); two comparisons.
// CEP:EVIDENCE: count-bound assertions in tests/syscall_tests.rs.
// CEP:SECURITY: Untrusted word classification only (threat model TM-2).
#[inline]
pub fn validate_count(count: u64, bound: u64) -> Result<(), SyscallError> {
    if count == 0 || count > bound {
        return Err(SyscallError::BadLength);
    }
    Ok(())
}
