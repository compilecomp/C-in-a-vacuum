// CEP:FILE: source/kernel/civ-thread/src/context.rs
// CEP:WHAT: The register-context model (ticket CEP-92): the fixed-layout x86-64 general-purpose register file (RIP, RSP, RBP, RBX, R12 through R15, RAX, RCX, RDX, RSI, RDI, plus the modeled RFLAGS word), the per-thread saved-context record (validity generation plus the captured register image), and the thread table's context surface — save (snapshot into a caller-provided fixed-layout frame carrying the interpreted register words and the never-interpreted XSAVE-region bytes), restore (validated reload from a frame under the validity-generational discipline), and the saved-context read.
// CEP:WHY: design.md 3.3 names the register context as a thread-manager component and design.md 3.1 makes the saved register state the execution boundary the scheduler switches through; a fixed-layout register file with a generational frame discipline replaces the former validity-stamp stand-in so "this thread's saved registers" is a typed, byte-exact, provable fact while the crate stays a host-testable model — no real register access and no context switch happen here, and the port-side real swapcontext and the stub stack switch are the ticket's named residual.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: save_context returns the identifier classification (InvalidTid, TidEmpty, or StaleTid), IllegalTransition for a terminal thread, ContextShape for a frame whose length is not FRAME_BYTES or an XSAVE region whose length is not XSAVE_REGION_BYTES, ContextMisaligned for a frame whose base is not FRAME_ALIGNMENT_BYTES-aligned, and AccountingOverflow when the table's context-generation counter exhausts u64; restore_context returns the identifier classification, ContextShape for a wrong-length frame, a wrong-length XSAVE output, or a magic mismatch, ContextMisaligned for a misaligned frame, ContextMissing when the thread holds no saved context, and ContextStale when the frame's generation is not the slot's current context generation; every failed operation leaves the frame, the XSAVE output, and the table state byte-identical (validation precedes every write).
// CEP:ASSUMES: MODEL ONLY: save receives the register image from the caller — the port's real register capture (the interrupt frame plus the callee-saved pushes) and the real XSAVE/XRSTOR use of the frame's embedded XSAVE region are the port's scope, recorded as ticket CEP-92's residual; the FPU/SSE state travels as caller-provided XSAVE-region bytes (the 512-byte legacy x87/SSE area plus the 64-byte XSAVE header) copied verbatim and never interpreted; the 16-byte frame alignment models the FXSAVE/XSAVE family's destination alignment contract at the frame only, while the standalone caller XSAVE byte slices are model copies with no alignment interpretation; RFLAGS is stored as the modeled raw u64 word with the documented bit meanings (module docs) and is never masked or validated — every u64 value is a legal image; the frame byte order is little-endian (the x86-64 byte order); a thread's initial context (RIP at the entry point, RSP at the stack top) is installed by the port's makecontext-equivalent and reaches the model through save_context exactly like a deschedule capture; the context-generation counter is table-global and monotonic (zero is never issued, no value is ever re-issued), so a frame from any earlier save or from any other thread never validates.
// CEP:COST: save and restore O(FRAME_BYTES) (sixteen word stores or loads plus the 576-byte XSAVE-region copy); the saved-context read O(1); all allocation-free.
// CEP:EVIDENCE: adversarial matrices CS-c151 through CS-c156 in tests/thread_context_tests.rs; the migrated context observations in tests/thread_lifecycle_tests.rs and tests/thread_resource_tests.rs; Kani harnesses CS-b64 through CS-b66 in src/proofs/context.rs (recorded runs in verification/evidence/kani/).
// CEP:SECURITY: The saved register file and the XSAVE-region bytes are thread-private execution state (design.md CIV-REQ-009); restore is the loading boundary, so the validity-generation discipline makes a stale, foreign, or forged frame fail closed with a typed refusal (threat model TM-3 class), and the frame's never-interpreted bytes are never inspected beyond the verbatim copy.

//! Register-context model: the fixed-layout register file.
//!
//! # Frame layout (little-endian, 704 bytes total)
//!
//! ```text
//! word 0      FRAME_MAGIC (the fixed shape tag)
//! word 1      the context generation issued by the save
//! words 2-15  the register words, in order:
//!             RIP, RSP, RBP, RBX, R12, R13, R14, R15,
//!             RAX, RCX, RDX, RSI, RDI, RFLAGS
//! bytes 128-703  the XSAVE region: the 512-byte legacy x87/SSE
//!                area plus the 64-byte XSAVE header, copied
//!                verbatim, never interpreted
//! ```
//!
//! # RFLAGS bit map (the modeled u64 word; never masked)
//!
//! bit 0 CF, bit 1 fixed one, bit 2 PF, bit 3 fixed zero, bit 4 AF,
//! bit 5 fixed zero, bit 6 ZF, bit 7 SF, bit 8 TF, bit 9 IF, bit 10 DF,
//! bit 11 OF, bits 12-13 IOPL, bit 14 NT, bit 15 fixed zero, bit 16 RF,
//! bit 17 VM, bit 18 AC, bit 19 VIF, bit 20 VIP, bit 21 ID,
//! bits 22-63 reserved zero. The model stores and restores the raw
//! word exactly; interpreting or canonicalizing it is the port's scope.
//!
//! # Validity-generational discipline
//!
//! The table owns one monotonic context-generation counter; every save
//! issues the next value and records it with the register image in the
//! thread's slot. A frame validates at restore exactly when its recorded
//! generation equals the slot's current record, so a frame from an
//! earlier save of the same thread, a frame from another thread, or a
//! forged frame fails closed. `dispatch`, `exit`, and `destroy` consume
//! or scrub the saved context; `preempt` and `block` refuse a
//! deschedule until a context has been saved.

use crate::error::ThreadError;
use crate::id::ThreadId;
use crate::table::ThreadTable;

/// The fixed shape tag in the frame's first word: the ASCII tag
/// "CIVRGCTX" read as one little-endian u64.
// CEP:WHAT: The frame magic constant.
// CEP:WHY: The shape tag makes a foreign or random byte region fail the restore's shape check instead of being interpreted as a frame; one named constant keeps the tag single-sourced between the write and the check.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The tag value is arbitrary but fixed for the model's lifetime; changing it invalidates every frame in flight and requires a registry update.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: adversarial matrix CS-c152 in tests/thread_context_tests.rs; Kani harness CS-b64.
pub const FRAME_MAGIC: u64 = u64::from_le_bytes(*b"CIVRGCTX");

/// The XSAVE-region size carried inside every frame: the 512-byte legacy
/// x87/SSE area plus the 64-byte XSAVE header.
// CEP:WHAT: The XSAVE-region byte-length constant.
// CEP:WHY: Callers size their XSAVE source and destination buffers from one named constant, and the shape refusal and the copy bounds stay in lockstep with it (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The modeled region is the XSAVE legacy area plus header only; components beyond (YMM and later) depend on hardware-discovered feature bits (design 0.4.1 rule 7) and are the port's scope.
// CEP:COST: compile-time only; sets the frame's tail size.
// CEP:EVIDENCE: adversarial matrix CS-c151 in tests/thread_context_tests.rs; Kani harness CS-b65.
pub const XSAVE_REGION_BYTES: usize = XSAVE_LEGACY_BYTES + XSAVE_HEADER_BYTES;

/// The total frame size: the two-word header, the fourteen register
/// words, and the XSAVE region.
// CEP:WHAT: The frame byte-length constant.
// CEP:WHY: Callers allocate frames from one named constant; the shape refusal checks exactly this length so a shorter or longer region is never written or read, and the compile-time layout assertion below keeps the constant in lockstep with the word offsets and the XSAVE offset (the silent-truncation defect class this guard exists for).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The layout is fixed by the module docs; the static assertion pins the header, register words, and XSAVE region to exactly tile the frame.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: adversarial matrix CS-c152 in tests/thread_context_tests.rs; Kani harness CS-b64.
pub const FRAME_BYTES: usize = FRAME_WORD_COUNT * WORD_BYTES + XSAVE_REGION_BYTES;

/// Compile-time layout tiling check: the word region plus the XSAVE region
/// must exactly cover the frame (no silent gap or overrun).
const _: () = assert!(XSAVE_REGION_BYTE_OFFSET + XSAVE_REGION_BYTES == FRAME_BYTES);

/// The frame alignment contract: the frame base must be 16-byte aligned
/// so the embedded XSAVE region is a legal FXSAVE/XSAVE destination.
// CEP:WHAT: The frame alignment constant.
// CEP:WHY: The FXSAVE/XSAVE family requires a 16-byte-aligned destination; modeling the contract at the frame makes the model refuse to write a frame the port could not hand to the real instruction.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The alignment contract is modeled at the frame only; the standalone caller XSAVE byte slices are model copies with no alignment interpretation (file header).
// CEP:COST: compile-time only; one modulo check per save and restore.
// CEP:EVIDENCE: adversarial matrix CS-c152 in tests/thread_context_tests.rs.
pub const FRAME_ALIGNMENT_BYTES: usize = 16;

/// One byte per word: the frame's unit of interpretation.
const WORD_BYTES: usize = 8;
/// The legacy x87/SSE area of the XSAVE region.
const XSAVE_LEGACY_BYTES: usize = 512;
/// The XSAVE header that follows the legacy area.
const XSAVE_HEADER_BYTES: usize = 64;
/// The number of interpreted register words: thirteen general-purpose
/// registers plus RFLAGS.
const REGISTER_WORD_COUNT: usize = 14;
/// The frame word count: the two-word header plus the register words.
const FRAME_WORD_COUNT: usize = FRAME_HEADER_WORDS + REGISTER_WORD_COUNT;
/// The header word count: the magic word and the generation word.
const FRAME_HEADER_WORDS: usize = 2;
/// The word index of the magic tag.
const FRAME_MAGIC_WORD_INDEX: usize = 0;
/// The word index of the context generation.
const FRAME_GENERATION_WORD_INDEX: usize = 1;
/// The word index of the first register word.
const FRAME_REGISTER_BASE_WORD_INDEX: usize = FRAME_HEADER_WORDS;
/// The byte offset of the embedded XSAVE region.
const XSAVE_REGION_BYTE_OFFSET: usize = FRAME_WORD_COUNT * WORD_BYTES;

/// One of the thirteen modeled general-purpose registers (RFLAGS is the
/// separate modeled flags word).
// CEP:WHAT: The general-purpose register selector enumeration.
// CEP:WHY: Named selection keeps every read on the documented register set instead of raw indices the caller could send out of range; the closed variant set is the register file's interpreted surface.
// CEP:STATUS: complete
// CEP:FAILURE: none; the closed variant set is total.
// CEP:ASSUMES: The set is exactly the x86-64 general-purpose registers minus RSP-free variants the design names; RFLAGS is not a member because it is the modeled flags word with its own accessor.
// CEP:COST: O(1) discriminant match.
// CEP:EVIDENCE: adversarial matrix CS-c156 in tests/thread_context_tests.rs.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum GeneralRegister {
    /// The instruction pointer.
    Rip,
    /// The stack pointer.
    Rsp,
    /// The frame pointer.
    Rbp,
    /// The base register.
    Rbx,
    /// Callee-saved register twelve.
    R12,
    /// Callee-saved register thirteen.
    R13,
    /// Callee-saved register fourteen.
    R14,
    /// Callee-saved register fifteen.
    R15,
    /// The accumulator.
    Rax,
    /// The counter register.
    Rcx,
    /// The data register.
    Rdx,
    /// The source index.
    Rsi,
    /// The destination index.
    Rdi,
}

/// The fixed-layout register file: the modeled image of the thirteen
/// x86-64 general-purpose registers plus the RFLAGS word.
// CEP:WHAT: The register file structure.
// CEP:WHY: The typed image is what save records, restore returns, and the state witness compares; private fields keep register forgery out of reach of callers, and Copy keeps the CEP-SMT-01 byte-identity comparison mechanical.
// CEP:STATUS: complete
// CEP:FAILURE: none; every u64 value is a legal image for every register and RFLAGS (no interpretation, file header).
// CEP:ASSUMES: The field order matches the documented frame word order (module docs) so the codec is a position-for-position copy.
// CEP:COST: O(1) per construction or read; Copy type with no drop glue.
// CEP:EVIDENCE: adversarial matrices CS-c151 and CS-c156 in tests/thread_context_tests.rs; Kani harness CS-b64.
// CEP:SECURITY: Private fields prevent forged register images outside the crate; the image is thread-private execution state.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct RegisterFile {
    rip: u64,
    rsp: u64,
    rbp: u64,
    rbx: u64,
    r12: u64,
    r13: u64,
    r14: u64,
    r15: u64,
    rax: u64,
    rcx: u64,
    rdx: u64,
    rsi: u64,
    rdi: u64,
    rflags: u64,
}

impl RegisterFile {
    /// Builds a register image from the fourteen named values, in the
    /// documented frame word order.
    // CEP:ID: CS-a170
    // CEP:WHAT: Constructs the register file from the fourteen named register values.
    // CEP:WHY: The port and the tests need one total constructor in the documented order (RIP, RSP, RBP, RBX, R12 through R15, RAX, RCX, RDX, RSI, RDI, RFLAGS); totality is honest because every u64 value is a legal image (no interpretation).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The argument order is the frame word order (module docs); callers building a deschedule capture pass the captured values, callers building an initial context pass the entry point and stack top.
    // CEP:COST: O(1); fourteen field stores folded into one constant-time construction.
    // CEP:EVIDENCE: adversarial matrices CS-c151 and CS-c156 in tests/thread_context_tests.rs; Kani harness CS-b64.
    // CEP:SECURITY: The image is execution state; construction grants no authority beyond carrying values.
    #[inline]
    #[must_use]
    pub const fn new(
        rip: u64,
        rsp: u64,
        rbp: u64,
        rbx: u64,
        r12: u64,
        r13: u64,
        r14: u64,
        r15: u64,
        rax: u64,
        rcx: u64,
        rdx: u64,
        rsi: u64,
        rdi: u64,
        rflags: u64,
    ) -> Self {
        Self {
            rip,
            rsp,
            rbp,
            rbx,
            r12,
            r13,
            r14,
            r15,
            rax,
            rcx,
            rdx,
            rsi,
            rdi,
            rflags,
        }
    }

    /// Reads one named general-purpose register.
    // CEP:ID: CS-a171
    // CEP:WHAT: Reads one register of the file by name.
    // CEP:WHY: Diagnostics and the port's switch code need named reads; the closed selector keeps every read on the documented register set with no index arithmetic to send out of range.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over the closed selector.
    // CEP:ASSUMES: RFLAGS is read through the rflags accessor, not this selector.
    // CEP:COST: O(1); one discriminant match.
    // CEP:EVIDENCE: adversarial matrix CS-c156 in tests/thread_context_tests.rs.
    #[inline]
    #[must_use]
    pub const fn read(&self, register: GeneralRegister) -> u64 {
        match register {
            GeneralRegister::Rip => self.rip,
            GeneralRegister::Rsp => self.rsp,
            GeneralRegister::Rbp => self.rbp,
            GeneralRegister::Rbx => self.rbx,
            GeneralRegister::R12 => self.r12,
            GeneralRegister::R13 => self.r13,
            GeneralRegister::R14 => self.r14,
            GeneralRegister::R15 => self.r15,
            GeneralRegister::Rax => self.rax,
            GeneralRegister::Rcx => self.rcx,
            GeneralRegister::Rdx => self.rdx,
            GeneralRegister::Rsi => self.rsi,
            GeneralRegister::Rdi => self.rdi,
        }
    }

    /// Reads the modeled RFLAGS word.
    // CEP:ID: CS-a172
    // CEP:WHAT: Reads the modeled RFLAGS word.
    // CEP:WHY: The flags word is the fourteenth interpreted frame word with the documented bit map (module docs); a dedicated accessor keeps the flags read named and separate from the general-purpose selector.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The raw word is returned unmasked; bit interpretation is the port's scope.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: adversarial matrix CS-c151 in tests/thread_context_tests.rs (boundary values 0, 1, and the maximum round-trip exactly).
    #[inline]
    #[must_use]
    pub const fn rflags(&self) -> u64 {
        self.rflags
    }

    /// The register words in the documented frame order.
    // CEP:WHAT: Returns the fourteen register words as the frame-ordered array.
    // CEP:WHY: The frame codec and the layout assertions need the whole image in one position-for-position form; private visibility keeps the array a crate-internal representation detail.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The array order is the frame word order (module docs).
    // CEP:COST: O(REGISTER_WORD_COUNT); one array construction.
    // CEP:EVIDENCE: Kani harness CS-b64; adversarial matrix CS-c151 in tests/thread_context_tests.rs.
    #[inline]
    pub(crate) const fn as_words(&self) -> [u64; REGISTER_WORD_COUNT] {
        [
            self.rip,
            self.rsp,
            self.rbp,
            self.rbx,
            self.r12,
            self.r13,
            self.r14,
            self.r15,
            self.rax,
            self.rcx,
            self.rdx,
            self.rsi,
            self.rdi,
            self.rflags,
        ]
    }

    /// Builds the register file from the frame-ordered words.
    // CEP:WHAT: Constructs the register file from a frame-ordered word array.
    // CEP:WHY: The restore path parses the frame's fourteen interpreted words into the typed image; keeping the parse crate-private leaves the public constructor the named one.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The array order is the frame word order (module docs).
    // CEP:COST: O(REGISTER_WORD_COUNT); fourteen field stores.
    // CEP:EVIDENCE: Kani harness CS-b64.
    #[inline]
    pub(crate) const fn from_words(words: [u64; REGISTER_WORD_COUNT]) -> Self {
        Self {
            rip: words[0],
            rsp: words[1],
            rbp: words[2],
            rbx: words[3],
            r12: words[4],
            r13: words[5],
            r14: words[6],
            r15: words[7],
            rax: words[8],
            rcx: words[9],
            rdx: words[10],
            rsi: words[11],
            rdi: words[12],
            rflags: words[13],
        }
    }
}

/// The saved register context of one thread: the validity generation
/// plus the captured register image. Generation zero is the named
/// no-saved-context state; the table's monotonic counter never issues
/// zero.
// CEP:WHAT: The per-thread saved-context record.
// CEP:WHY: The thread object of design.md 3.3 holds its saved register context; pairing the generation with the image makes the record both the validity authority at restore and the inspectable capture for diagnostics, while Copy keeps the byte-identity witness mechanical.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: Generation semantics (zero means none, monotonic issue, consumption at dispatch and scrubbing at exit and destroy) are enforced exclusively by ThreadTable; the record is only observable through the table's surface.
// CEP:COST: O(1) per field access; Copy type with no drop glue.
// CEP:EVIDENCE: adversarial matrices CS-c151 through CS-c154 in tests/thread_context_tests.rs; Kani harness CS-b66.
// CEP:SECURITY: Kernel-internal state; records are issued by the table's save, never accepted from callers.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct RegisterContext {
    generation: u64,
    registers: RegisterFile,
}

impl RegisterContext {
    /// The no-saved-context record: generation zero, no image.
    // CEP:WHAT: Constructs the empty saved-context record.
    // CEP:WHY: Caller-provided slot memory and every consumption path need one named empty value so "no saved context" is mechanical; the zero generation is unreachable from the issuing counter (it pre-increments from zero).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The zeroed image is inert data — it is never restorable because the generation is zero.
    // CEP:COST: O(1) constant fold.
    // CEP:EVIDENCE: the lifecycle context observations in tests/thread_lifecycle_tests.rs and tests/thread_resource_tests.rs.
    #[inline]
    pub(crate) const fn none() -> Self {
        Self {
            generation: 0,
            registers: RegisterFile::new(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        }
    }

    /// True when the record represents a saved context.
    // CEP:WHAT: The saved predicate on the context record.
    // CEP:WHY: The lifecycle operations and the tests need one definition of "this thread holds a saved context"; generation nonzero is exactly the issued-space (zero is never issued).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate.
    // CEP:ASSUMES: The issuing counter pre-increments from zero, so zero is never an issued generation.
    // CEP:COST: O(1); one comparison.
    // CEP:EVIDENCE: the lifecycle context observations in tests/thread_lifecycle_tests.rs; adversarial matrix CS-c154.
    #[inline]
    #[must_use]
    pub const fn is_saved(&self) -> bool {
        self.generation != 0
    }

    /// The validity generation of the record (zero when none).
    // CEP:WHAT: Reads the record's generation.
    // CEP:WHY: Diagnostics and the frame correlation need the issued generation; the read is observation, not authority.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The value is issued by the table's save.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: adversarial matrix CS-c155 in tests/thread_context_tests.rs; Kani harness CS-b66.
    #[inline]
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// The captured register image of the record.
    // CEP:WHAT: Reads the record's register image.
    // CEP:WHY: Diagnostics and the tests observe the captured registers through the table without a frame; the read is observation, not authority.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The image is meaningful only when the record is saved.
    // CEP:COST: O(1); one Copy.
    // CEP:EVIDENCE: adversarial matrix CS-c151 in tests/thread_context_tests.rs; Kani harness CS-b64.
    #[inline]
    #[must_use]
    pub const fn registers(&self) -> RegisterFile {
        self.registers
    }

    /// Records a capture: the issued generation plus the image.
    // CEP:WHAT: Constructs the saved record from an issued generation and a register image.
    // CEP:WHY: The save path is the only constructor of a saved record; crate privacy keeps issuance inside the table's checked operation.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The caller passes a nonzero issued generation.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: Kani harness CS-b64.
    #[inline]
    pub(crate) const fn capture(generation: u64, registers: RegisterFile) -> Self {
        Self {
            generation,
            registers,
        }
    }
}

/// Stores one little-endian word into the frame.
// CEP:WHAT: Writes one u64 word at a word index of the frame.
// CEP:WHY: The codec's unit store; little-endian is the x86-64 byte order the frame layout documents.
// CEP:STATUS: complete
// CEP:FAILURE: none; the word index is a constant or the bounded register-position loop, and the frame length was validated as FRAME_BYTES before any call.
// CEP:ASSUMES: Called only after the frame's length and alignment validation.
// CEP:COST: O(WORD_BYTES).
// CEP:EVIDENCE: Kani harness CS-b64 (the layout word assertions).
fn store_word(frame: &mut [u8], word_index: usize, value: u64) {
    let offset = word_index * WORD_BYTES;
    let bytes = value.to_le_bytes();
    for (destination, source) in frame[offset..offset + WORD_BYTES]
        .iter_mut()
        .zip(bytes.iter())
    {
        *destination = *source;
    }
}

/// Loads one little-endian word from the frame.
// CEP:WHAT: Reads one u64 word at a word index of the frame.
// CEP:WHY: The codec's unit load; the same little-endian contract as the store.
// CEP:STATUS: complete
// CEP:FAILURE: none; the word index is a constant or the bounded register-position loop, and the frame length was validated as FRAME_BYTES before any call.
// CEP:ASSUMES: Called only after the frame's length and alignment validation.
// CEP:COST: O(WORD_BYTES).
// CEP:EVIDENCE: Kani harness CS-b64.
fn load_word(frame: &[u8], word_index: usize) -> u64 {
    let offset = word_index * WORD_BYTES;
    let mut bytes = [0u8; WORD_BYTES];
    for (destination, source) in bytes
        .iter_mut()
        .zip(frame[offset..offset + WORD_BYTES].iter())
    {
        *destination = *source;
    }
    u64::from_le_bytes(bytes)
}

/// Copies the XSAVE region byte-for-byte (named for proof stubbing).
// CEP:WHAT: Copies exactly the XSAVE-region bytes between same-length slices.
// CEP:WHY: The FPU/SSE state is never interpreted, so the copy is the identity on bytes; one named function keeps the verbatim contract single-sourced and stubbable for the resource-limited proof family.
// CEP:STATUS: complete
// CEP:FAILURE: none; the zip stops at the shorter slice, and both operands are exactly XSAVE_REGION_BYTES long at every call site (validated before the call).
// CEP:ASSUMES: Called only with XSAVE_REGION_BYTES-length operands.
// CEP:COST: O(XSAVE_REGION_BYTES).
// CEP:EVIDENCE: Kani harness CS-b65 (the symbolic-position byte-integrity property).
fn copy_xsave_region(destination: &mut [u8], source: &[u8]) {
    for (slot, byte) in destination.iter_mut().zip(source.iter()) {
        *slot = *byte;
    }
}

impl ThreadTable<'_> {
    /// Snapshots the given register image and XSAVE-region bytes into the
    /// caller-provided frame, records the saved context with a fresh
    /// validity generation in the resolved thread's slot, and returns the
    /// issued generation.
    // CEP:ID: CS-a173
    // CEP:WHAT: Resolves a thread identifier, validates the frame and the XSAVE region, issues the next table-global context generation, writes the fixed-layout frame (magic, generation, register words, XSAVE bytes), and records the saved context in the slot.
    // CEP:WHY: Design.md 3.3 register context: descheduling a running thread (and installing a fresh thread's initial image) must capture the registers; the save is the model's capture point — the caller supplies the image the port's real capture produced — and the frame is the artifact the port's real switch consumes, so both sides share one validated, generational representation.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns the identifier classification (InvalidTid, TidEmpty, or StaleTid), IllegalTransition when the thread is terminal, ContextShape when the frame length is not FRAME_BYTES or the XSAVE region length is not XSAVE_REGION_BYTES, ContextMisaligned when the frame base is not 16-byte aligned, AccountingOverflow when the table's context-generation counter exhausts u64 (unreachable within any table lifetime; declared and typed, not wrapped); the frame, the XSAVE region, and the table state are byte-identical on every error path because every check precedes every write.
    // CEP:ASSUMES: MODEL ONLY: the register image and the XSAVE bytes are caller-supplied (the port's real register capture and real XSAVE instruction use are the ticket CEP-92 residual); the thread may be in any non-terminal state — a Running thread's deschedule capture, a Ready or Blocked thread's saved-context modification (the signal-delivery pattern), or an Embryo or Ready thread's initial-image installation; the issued generation is table-global and never re-issued, so every save invalidates every earlier frame.
    // CEP:COST: O(FRAME_BYTES); sixteen word stores plus the 576-byte XSAVE-region copy; one checked add; no allocation.
    // CEP:EVIDENCE: adversarial matrices CS-c151 through CS-c153 in tests/thread_context_tests.rs; Kani harnesses CS-b64 through CS-b66.
    // CEP:SECURITY: The frame's generation makes this capture unforgeable by a stale re-presentation (threat model TM-3 class); the never-interpreted XSAVE bytes are copied, never inspected.
    pub fn save_context(
        &mut self,
        tid: ThreadId,
        registers: &RegisterFile,
        xsave: &[u8],
        frame: &mut [u8],
    ) -> Result<u64, ThreadError> {
        let index = self.resolve(tid)?;
        if self.slots[index].state.is_terminal() {
            return Err(ThreadError::IllegalTransition);
        }
        if frame.len() != FRAME_BYTES {
            return Err(ThreadError::ContextShape);
        }
        if frame.as_ptr().addr() % FRAME_ALIGNMENT_BYTES != 0 {
            return Err(ThreadError::ContextMisaligned);
        }
        if xsave.len() != XSAVE_REGION_BYTES {
            return Err(ThreadError::ContextShape);
        }
        let generation = match self.context_seq.checked_add(1) {
            Some(next) => next,
            None => return Err(ThreadError::AccountingOverflow),
        };
        self.context_seq = generation;
        store_word(frame, FRAME_MAGIC_WORD_INDEX, FRAME_MAGIC);
        store_word(frame, FRAME_GENERATION_WORD_INDEX, generation);
        let words = registers.as_words();
        for position in 0..REGISTER_WORD_COUNT {
            store_word(
                frame,
                FRAME_REGISTER_BASE_WORD_INDEX + position,
                words[position],
            );
        }
        copy_xsave_region(
            &mut frame[XSAVE_REGION_BYTE_OFFSET..FRAME_BYTES],
            &xsave[..XSAVE_REGION_BYTES],
        );
        self.slots[index].context = RegisterContext::capture(generation, *registers);
        Ok(generation)
    }

    /// Reloads the saved register context of the resolved thread from the
    /// given frame under the validity-generational discipline: the frame
    /// must carry the exact shape (length, alignment, magic) and the exact
    /// current generation, and the thread must hold a saved context.
    // CEP:ID: CS-a174
    // CEP:WHAT: Resolves a thread identifier, validates the frame's shape and alignment, checks the frame's magic, matches the frame's generation against the slot's current saved context, and returns the parsed register file with the XSAVE-region bytes copied out.
    // CEP:WHY: Design.md 3.1/3.3: the restore is the loading boundary of the execution model — the port hands back the thread's own current frame and receives the registers it will load — and the generation match is what makes a stale frame (an earlier save of the same thread), a foreign frame (another thread's save), or a forged frame fail closed with a typed refusal instead of loading wrong registers.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns the identifier classification (InvalidTid, TidEmpty, or StaleTid), ContextShape when the frame length is not FRAME_BYTES, the XSAVE output length is not XSAVE_REGION_BYTES, or the frame's magic word is not FRAME_MAGIC, ContextMisaligned when the frame base is not 16-byte aligned, ContextMissing when the thread holds no saved context (fresh thread, or consumed by dispatch, exit, or destroy), ContextStale when the frame's generation is not the slot's current generation; the XSAVE output and the table state are byte-identical on every error path, and the frame is never written (restore is a read).
    // CEP:ASSUMES: MODEL ONLY: the parsed register file and the copied XSAVE bytes are returned to the caller for the port's real register reload — no registers change here (ticket CEP-92 residual); restore is non-consuming (the record stays saved until dispatch, exit, or destroy consumes it) so a retry or a re-read is legal; the frame is the data authority for the register image (the slot's copy is the diagnostic record; the generation equality is the validity discipline).
    // CEP:COST: O(FRAME_BYTES); sixteen word loads plus the 576-byte XSAVE-region copy; no allocation.
    // CEP:EVIDENCE: adversarial matrices CS-c152, CS-c153, and CS-c155 in tests/thread_context_tests.rs; Kani harnesses CS-b64 and CS-b66.
    // CEP:SECURITY: The generation match is the anti-stale and anti-foreign defense (threat model TM-3 class); a frame that validates belongs to this thread's current save by the table-global monotonic counter.
    pub fn restore_context(
        &self,
        tid: ThreadId,
        frame: &[u8],
        xsave_out: &mut [u8],
    ) -> Result<RegisterFile, ThreadError> {
        let index = self.resolve(tid)?;
        if frame.len() != FRAME_BYTES {
            return Err(ThreadError::ContextShape);
        }
        if frame.as_ptr().addr() % FRAME_ALIGNMENT_BYTES != 0 {
            return Err(ThreadError::ContextMisaligned);
        }
        if load_word(frame, FRAME_MAGIC_WORD_INDEX) != FRAME_MAGIC {
            return Err(ThreadError::ContextShape);
        }
        if xsave_out.len() != XSAVE_REGION_BYTES {
            return Err(ThreadError::ContextShape);
        }
        let context = self.slots[index].context;
        if !context.is_saved() {
            return Err(ThreadError::ContextMissing);
        }
        if load_word(frame, FRAME_GENERATION_WORD_INDEX) != context.generation() {
            return Err(ThreadError::ContextStale);
        }
        let mut words = [0u64; REGISTER_WORD_COUNT];
        for position in 0..REGISTER_WORD_COUNT {
            words[position] = load_word(frame, FRAME_REGISTER_BASE_WORD_INDEX + position);
        }
        copy_xsave_region(
            &mut xsave_out[..XSAVE_REGION_BYTES],
            &frame[XSAVE_REGION_BYTE_OFFSET..FRAME_BYTES],
        );
        Ok(RegisterFile::from_words(words))
    }

    /// Reads the resolved thread's saved register-context record.
    // CEP:WHAT: Resolves a thread identifier and returns that thread's saved-context record (validity generation plus register image).
    // CEP:WHY: Design.md 3.3 register context: diagnostics and the scheduler increment need to observe which threads hold a saved context and what it holds; the read passes the fail-closed identifier resolution and returns the record without granting authority.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidTid, TidEmpty, or StaleTid for unresolvable identifiers; the record itself is observation, not an error.
    // CEP:ASSUMES: The record is kernel-internal state issued by save_context; the no-saved-context record (generation zero) is the named empty value.
    // CEP:COST: O(1) resolution.
    // CEP:EVIDENCE: the migrated context observations in tests/thread_lifecycle_tests.rs and tests/thread_resource_tests.rs; adversarial matrix CS-c154.
    // CEP:SECURITY: The read leaks the thread's own saved generation and image only to the resolved identifier's caller; no cross-thread read resolves.
    pub fn saved_context(&self, tid: ThreadId) -> Result<RegisterContext, ThreadError> {
        let index = self.resolve(tid)?;
        Ok(self.slots[index].context)
    }
}
