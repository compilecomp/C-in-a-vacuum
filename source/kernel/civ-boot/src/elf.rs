// CEP:FILE: source/kernel/civ-boot/src/elf.rs
// CEP:WHAT: The ELF64 image model: the little-endian header codec with exact field offsets, the ELF64 header validator (magic, class, byte order, type, machine, entry, program-header table containment), the program-header validator (PT_LOAD/PT_NULL only, file size within memory size, file bytes contained in the image, canonical and page-aligned virtual addresses), and the validated ElfImage view with per-segment accessors.
// CEP:WHY: design.md 2.2 (ELF64 loader, ELF header validator, ELF section validator) and 13.3 (ELF verifier, relocation verifier) make structural image validation the first boot gate; parsing into a validated borrowed view gives the segment loader and relocation processor one proof-backed input instead of re-reading raw firmware bytes, and every read is bounds-checked so no malformed image (threat model TM-1) can panic the loader (CIV-REQ-001/002, standards Law 6).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: ElfHeader::parse and ElfImage::new fail closed with typed BootError variants (HeaderOutOfBounds through VaddrNotAligned) and never panic: every field read is bounds-checked, every size arithmetic uses checked or bounded operations, and no image content is trusted before validation.
// CEP:ASSUMES: The image is a caller-provided byte slice (firmware-delivered kernel image, ticket CEP-123 supplies the real source); the model reads fields little-endian per the ELF64 ABI; e_phnum is at most the u16 domain and the program-header table must be fully contained in the image slice before any phdr field is read; PT_NULL headers are structurally validated but carry no load.
// CEP:COST: O(1) header parse (fixed field reads); O(phnum) program-header validation with O(1) work per header; load_segment is O(phnum) per query; no allocation.
// CEP:EVIDENCE: adversarial matrix in source/kernel/civ-boot/tests/boot_tests.rs (test_header_rejects_short_image_and_identity_faults, test_program_headers_reject_types_sizes_and_addresses); Kani harness proof_elf_header_validation_total in source/kernel/civ-boot/src/proofs.rs.
// CEP:SECURITY: The image bytes are untrusted firmware/device input (threat model TM-1): every length-derived slice access is guarded by a prior containment check, the magic and identity checks are the anti-confusion gate before any address arithmetic, and no image field reaches memory mapping without canonicality and alignment validation (design.md CIV-REQ-012).

//! ELF64 header and program-header validation over caller bytes.

use crate::error::BootError;
use crate::page_build::{is_canonical, PAGE_SIZE};

/// The ELF magic bytes of e_ident[0..4].
pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
/// The ELFCLASS64 class byte of e_ident.
pub const ELFCLASS64: u8 = 2;
/// The little-endian data byte of e_ident.
pub const ELFDATA2LSB: u8 = 2;
/// The ET_EXEC object type: a statically placed executable.
pub const ET_EXEC: u16 = 2;
/// The EM_X86_64 machine type.
pub const EM_X86_64: u16 = 62;
/// The PT_NULL program-header type: ignore this header.
pub const PT_NULL: u32 = 0;
/// The PT_LOAD program-header type: a loadable segment.
pub const PT_LOAD: u32 = 1;
/// The fixed size of the ELF64 header, in bytes.
pub const ELF_HEADER_SIZE: usize = 64;
/// The fixed size of one ELF64 program header, in bytes.
pub const PHENT_SIZE: u64 = 56;
/// Byte offset of the ELF class field in e_ident.
pub const EI_CLASS: usize = 4;
/// Byte offset of the ELF byte-order field in e_ident.
pub const EI_DATA: usize = 5;
/// Byte offset of the object type field.
pub const E_TYPE_OFF: usize = 16;
/// Byte offset of the machine type field.
pub const E_MACHINE_OFF: usize = 18;
/// Byte offset of the entry point field.
pub const E_ENTRY_OFF: usize = 24;
/// Byte offset of the program-header table offset field.
pub const E_PHOFF_OFF: usize = 32;
/// Byte offset of the program-header count field.
pub const E_PHNUM_OFF: usize = 56;
/// Byte offset of the type field inside one program header.
pub const P_TYPE_OFF: usize = 0;
/// Byte offset of the file offset field inside one program header.
pub const P_OFFSET_OFF: usize = 8;
/// Byte offset of the virtual address field inside one program header.
pub const P_VADDR_OFF: usize = 16;
/// Byte offset of the file size field inside one program header.
pub const P_FILESZ_OFF: usize = 32;
/// Byte offset of the memory size field inside one program header.
pub const P_MEMSZ_OFF: usize = 40;

/// Byte width of one u16 codec field.
const U16_BYTES: usize = 2;
/// Byte width of one u32 codec field.
const U32_BYTES: usize = 4;
/// Byte width of one u64 codec field.
const U64_BYTES: usize = 8;
/// Bits consumed per codec byte.
const BITS_PER_BYTE: usize = 8;
/// Shift of the high byte in a u16 little-endian pair.
const U16_SHIFT: u16 = 8;
/// Shift of the second byte of a u32 little-endian word.
const U32_SHIFT_A: u32 = 8;
/// Shift of the third byte of a u32 little-endian word.
const U32_SHIFT_B: u32 = 16;
/// Shift of the high byte of a u32 little-endian word.
const U32_SHIFT_C: u32 = 24;

// CEP:WHAT: Reads one little-endian u16 field at a byte offset.
// CEP:WHY: The header codec must be total over arbitrary image slices (threat model TM-1): a bounds-checked read returning Option keeps malformed images on a typed failure path instead of a slice panic (standards Law 6).
// CEP:STATUS: complete
// CEP:FAILURE: Returns None when the field would cross the image end; never panics.
// CEP:ASSUMES: The offset is a field offset; callers validate containment before relying on the value.
// CEP:COST: O(1); two byte loads and one shift-or; no allocation.
// CEP:EVIDENCE: header parse tests over short images; Kani harness proof_elf_header_validation_total.
// CEP:SECURITY: Reads untrusted bytes and classifies them; no trust decision inside the codec.
pub(crate) fn read_u16_le(image: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(U16_BYTES)?;
    if end > image.len() {
        return None;
    }
    let low = u16::from(image[offset]);
    let high = u16::from(image[offset + 1]);
    Some(low | (high << U16_SHIFT))
}

// CEP:WHAT: Reads one little-endian u32 field at a byte offset.
// CEP:WHY: The program-header codec needs the type field; the same total bounds-checked shape as the u16 read keeps every phdr read panic-free over arbitrary images (standards Law 6).
// CEP:STATUS: complete
// CEP:FAILURE: Returns None when the field would cross the image end; never panics.
// CEP:ASSUMES: The offset is a field offset inside one program header.
// CEP:COST: O(1); four byte loads and three shift-ors; no allocation.
// CEP:EVIDENCE: program-header tests over truncated tables.
// CEP:SECURITY: Reads untrusted bytes and classifies them; no trust decision inside the codec.
pub(crate) fn read_u32_le(image: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(U32_BYTES)?;
    if end > image.len() {
        return None;
    }
    let b0 = u32::from(image[offset]);
    let b1 = u32::from(image[offset + 1]);
    let b2 = u32::from(image[offset + 2]);
    let b3 = u32::from(image[offset + 3]);
    Some(b0 | (b1 << U32_SHIFT_A) | (b2 << U32_SHIFT_B) | (b3 << U32_SHIFT_C))
}

// CEP:WHAT: Reads one little-endian u64 field at a byte offset.
// CEP:WHY: Address and size fields are u64; a loop-built bounds-checked read keeps the codec total over arbitrary images without eight unrolled loads duplicating the same guard (standards Law 6).
// CEP:STATUS: complete
// CEP:FAILURE: Returns None when the field would cross the image end; never panics.
// CEP:ASSUMES: The offset is a field offset; the loop runs the fixed U64_BYTES width.
// CEP:COST: O(1); eight byte loads and eight shift-ors inside a fixed-count loop; no allocation.
// CEP:EVIDENCE: header and phdr field round-trips across the test matrix; Kani harness proof_elf_header_validation_total.
// CEP:SECURITY: Reads untrusted bytes and classifies them; no trust decision inside the codec.
pub(crate) fn read_u64_le(image: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(U64_BYTES)?;
    if end > image.len() {
        return None;
    }
    let mut value: u64 = 0;
    let mut index = 0;
    while index < U64_BYTES {
        let byte = u64::from(image[offset + index]);
        value |= byte << (index * BITS_PER_BYTE);
        index += 1;
    }
    Some(value)
}

// CEP:WHAT: Writes one little-endian u64 value into a destination slice at a byte offset.
// CEP:WHY: The relocation processor patches eight-byte slots; a bounds-checked writer returning Option keeps the write total over arbitrary destination buffers (threat model TM-2, standards Law 6).
// CEP:STATUS: complete
// CEP:FAILURE: Returns None when the eight bytes would cross the destination end; never panics.
// CEP:ASSUMES: The offset was validated against the loaded-image containment before the call; the loop runs the fixed U64_BYTES width.
// CEP:COST: O(1); eight byte stores inside a fixed-count loop; no allocation.
// CEP:EVIDENCE: relocation write assertions in tests/boot_tests.rs; Kani harness proof_relocation_batch_transactional.
// CEP:SECURITY: Writes only caller-provided destination memory at a validated offset; the value is the wrapping sum of caller-supplied relocation inputs.
pub(crate) fn write_u64_le(dest: &mut [u8], offset: usize, value: u64) -> Option<()> {
    let end = offset.checked_add(U64_BYTES)?;
    if end > dest.len() {
        return None;
    }
    let mut index = 0;
    while index < U64_BYTES {
        let byte = (value >> (index * BITS_PER_BYTE)) as u8;
        dest[offset + index] = byte;
        index += 1;
    }
    Some(())
}

/// The validated ELF64 header.
///
/// A header exists only for image bytes that passed every identity
/// check: the ELF magic, ELFCLASS64, little-endian data, ET_EXEC type,
/// EM_X86_64 machine, a nonzero entry point, a nonzero program-header
/// count, and a program-header table fully contained in the image.
// CEP:WHAT: The validated ELF64 header record with its load-relevant fields.
// CEP:WHY: design.md 2.2 ELF header validator: the header is the trust gate for every later address computation; a private-field Copy record carries only the fields the loader needs so no subsystem re-parses raw bytes (CIV-REQ-012).
// CEP:STATUS: complete
// CEP:FAILURE: parse fails closed with the typed header errors and constructs nothing.
// CEP:ASSUMES: The image slice is the full kernel image; validation is over the fixed ELF64 header layout.
// CEP:COST: O(1) parse (fixed field reads and comparisons); Copy type with no drop glue.
// CEP:EVIDENCE: test_header_rejects_short_image_and_identity_faults in tests/boot_tests.rs; Kani harness proof_elf_header_validation_total.
// CEP:SECURITY: Header identity checks are the anti-confusion gate against a non-kernel or non-x86-64 image presented as the kernel (threat model TM-1; design.md CIV-REQ-012).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ElfHeader {
    entry: u64,
    phoff: u64,
    phnum: u16,
}

impl ElfHeader {
    /// Parses and validates the ELF64 header of `image`.
    ///
    /// Checks in order: image length covers the fixed header; the
    /// e_ident magic, class, and byte order match ELF64 little-endian;
    /// the type is ET_EXEC and the machine EM_X86_64; the entry point
    /// is nonzero; the program-header count is nonzero; and the
    /// program-header table `[e_phoff, e_phoff + e_phnum * 56)` is
    /// contained in the image. The first failing check's error is
    /// returned.
    // CEP:ID: CS-d01
    // CEP:WHAT: Validates the ELF64 header identity fields and program-header table containment over arbitrary image bytes, returning the exact first-failing typed error.
    // CEP:WHY: design.md 2.2 ELF header validator is the first boot gate; the ordered exact-failure contract makes boot diagnostics deterministic and lets the Kani harness prove the accepted iff condition and panic freedom over the full symbolic header space (CIV-REQ-001/012, standards Law 6).
    // CEP:STATUS: complete
    // CEP:FAILURE: Fails closed with HeaderOutOfBounds, BadMagic, BadClass, BadEndian, BadType, BadMachine, ZeroEntry, NoProgramHeaders, or PhdrOutOfBounds; never panics (all reads bounds-checked against the header-size guard, table end computed with checked u64 arithmetic).
    // CEP:ASSUMES: The image is untrusted firmware input (threat model TM-1); the header layout is the fixed ELF64 layout named by the offset constants.
    // CEP:COST: O(1); fixed field reads and comparisons, one checked multiply-add; no allocation.
    // CEP:EVIDENCE: test_header_rejects_short_image_and_identity_faults in tests/boot_tests.rs; Kani harness proof_elf_header_validation_total (symbolic header bytes, full iff oracle).
    // CEP:SECURITY: The magic, class, endianness, type, and machine checks reject a foreign or mislabeled binary before any of its addresses are interpreted; a forged header cannot make the loader trust wrong-layout fields.
    pub fn parse(image: &[u8]) -> Result<ElfHeader, BootError> {
        if image.len() < ELF_HEADER_SIZE {
            return Err(BootError::HeaderOutOfBounds);
        }
        let mut magic_ok = true;
        let mut index = 0;
        while index < ELF_MAGIC.len() {
            if image[index] != ELF_MAGIC[index] {
                magic_ok = false;
            }
            index += 1;
        }
        if !magic_ok {
            return Err(BootError::BadMagic);
        }
        if image[EI_CLASS] != ELFCLASS64 {
            return Err(BootError::BadClass);
        }
        if image[EI_DATA] != ELFDATA2LSB {
            return Err(BootError::BadEndian);
        }
        let e_type = read_u16_le(image, E_TYPE_OFF).ok_or(BootError::HeaderOutOfBounds)?;
        if e_type != ET_EXEC {
            return Err(BootError::BadType);
        }
        let machine = read_u16_le(image, E_MACHINE_OFF).ok_or(BootError::HeaderOutOfBounds)?;
        if machine != EM_X86_64 {
            return Err(BootError::BadMachine);
        }
        let entry = read_u64_le(image, E_ENTRY_OFF).ok_or(BootError::HeaderOutOfBounds)?;
        if entry == 0 {
            return Err(BootError::ZeroEntry);
        }
        let phnum = read_u16_le(image, E_PHNUM_OFF).ok_or(BootError::HeaderOutOfBounds)?;
        if phnum == 0 {
            return Err(BootError::NoProgramHeaders);
        }
        let phoff = read_u64_le(image, E_PHOFF_OFF).ok_or(BootError::HeaderOutOfBounds)?;
        let table_end = phoff.checked_add(u64::from(phnum) * PHENT_SIZE);
        let table_contained = match table_end {
            Some(end) => end <= image.len() as u64,
            None => false,
        };
        if !table_contained {
            return Err(BootError::PhdrOutOfBounds);
        }
        Ok(ElfHeader {
            entry,
            phoff,
            phnum,
        })
    }

    /// The validated nonzero entry point address.
    // CEP:WHAT: Returns the validated entry point.
    // CEP:WHY: The kernel handoff jumps to exactly this address; the accessor keeps the field behind the validation that proved it nonzero.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The header was produced by a successful parse.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: entry round-trip assertions in tests/boot_tests.rs.
    #[inline]
    pub const fn entry(&self) -> u64 {
        self.entry
    }

    /// The validated program-header table offset.
    // CEP:WHAT: Returns the program-header table offset.
    // CEP:WHY: The phdr walk in ElfImage uses the contained offset; the accessor marks the boundary where the raw offset becomes a validated one.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The header was produced by a successful parse.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: table walk assertions in tests/boot_tests.rs.
    #[inline]
    pub const fn phoff(&self) -> u64 {
        self.phoff
    }

    /// The validated nonzero program-header count.
    // CEP:WHAT: Returns the program-header count.
    // CEP:WHY: Every phdr loop is bounded by this count; the accessor keeps the bound single-sourced.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The header was produced by a successful parse.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: count assertions in tests/boot_tests.rs.
    #[inline]
    pub const fn phnum(&self) -> u16 {
        self.phnum
    }
}

/// The validated ELF64 image: a borrowed byte slice whose header and
/// every program header passed validation.
// CEP:WHAT: The validated image view over borrowed image bytes.
// CEP:WHY: design.md 2.2 ELF64 loader/segment loader split: the segment loader and relocation processor consume a validated view so no path re-trusts raw firmware bytes; the borrow ties the view's lifetime to the caller's image memory with zero copying (CIV-REQ-002).
// CEP:STATUS: complete
// CEP:FAILURE: new fails closed with the header errors or the program-header errors; the view itself has no failure paths.
// CEP:ASSUMES: The image slice is immutable for the view's lifetime (borrow-checked); the firmware port that produced the bytes is ticket CEP-123.
// CEP:COST: O(phnum) construction; O(phnum) per load_segment query; Copy view with no drop glue.
// CEP:EVIDENCE: validation matrix in tests/boot_tests.rs; Kani harnesses proof_elf_header_validation_total, proof_segment_load_transactional, proof_relocation_batch_transactional.
// CEP:SECURITY: The view is the trust boundary between untrusted image bytes (threat model TM-1) and every consumer: nothing behind this type re-reads unvalidated header fields.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ElfImage<'a> {
    bytes: &'a [u8],
    header: ElfHeader,
    load_count: u16,
}

impl<'a> ElfImage<'a> {
    /// Validates the header and every program header of `bytes`.
    ///
    /// After the header parse, each program header is checked in
    /// table order: its type is PT_LOAD or PT_NULL (anything else
    /// fails); a PT_LOAD segment must have `p_filesz <= p_memsz`, its
    /// file bytes `[p_offset, p_offset + p_filesz)` contained in the
    /// image, a canonical `p_vaddr`, and a page-aligned `p_vaddr`.
    /// The image must declare at least one PT_LOAD segment. The first
    /// failing check's error is returned and no view is built.
    // CEP:ID: CS-d02
    // CEP:WHAT: Validates every program header (type, file/memory size order, image containment, canonicality, page alignment) over the contained table and counts the load segments, failing closed with the exact first-failing error.
    // CEP:WHY: design.md 2.2 ELF segment loader and 13.3 ELF/section verifier require the whole table validated before any segment is planned; the exact ordered failure contract and the at-least-one-load rule make the loader's input total and deterministic (CIV-REQ-001/012, standards Law 6).
    // CEP:STATUS: complete
    // CEP:FAILURE: Fails closed with the header errors plus BadSegmentType, FileszExceedsMemsz, SegmentNotInImage, VaddrNotCanonical, VaddrNotAligned, or NoLoadSegments; never panics (reads are bounds-checked and table containment was proven by the header parse).
    // CEP:ASSUMES: The image is untrusted firmware input (threat model TM-1); the phdr table walk uses the header-validated containment so every field read is inside the image.
    // CEP:COST: O(phnum) with O(1) work per header; no allocation.
    // CEP:EVIDENCE: test_program_headers_reject_types_sizes_and_addresses in tests/boot_tests.rs; Kani harnesses over symbolically constructed images.
    // CEP:SECURITY: The per-segment checks bound what image-controlled addresses and sizes may claim before the loader maps them: no size may exceed its memory size, no file extent may leave the image, and no load address may be non-canonical or sub-page.
    pub fn new(bytes: &'a [u8]) -> Result<ElfImage<'a>, BootError> {
        let header = ElfHeader::parse(bytes)?;
        let mut load_count: u16 = 0;
        let mut index: u16 = 0;
        while index < header.phnum() {
            let base = (header.phoff() + u64::from(index) * PHENT_SIZE) as usize;
            let p_type = read_u32_le(bytes, base + P_TYPE_OFF).ok_or(BootError::PhdrOutOfBounds)?;
            if p_type != PT_LOAD && p_type != PT_NULL {
                return Err(BootError::BadSegmentType);
            }
            if p_type == PT_NULL {
                index += 1;
                continue;
            }
            let p_offset =
                read_u64_le(bytes, base + P_OFFSET_OFF).ok_or(BootError::PhdrOutOfBounds)?;
            let p_vaddr =
                read_u64_le(bytes, base + P_VADDR_OFF).ok_or(BootError::PhdrOutOfBounds)?;
            let p_filesz =
                read_u64_le(bytes, base + P_FILESZ_OFF).ok_or(BootError::PhdrOutOfBounds)?;
            let p_memsz =
                read_u64_le(bytes, base + P_MEMSZ_OFF).ok_or(BootError::PhdrOutOfBounds)?;
            if p_filesz > p_memsz {
                return Err(BootError::FileszExceedsMemsz);
            }
            let file_end = p_offset.checked_add(p_filesz);
            let file_contained = match file_end {
                Some(end) => end <= bytes.len() as u64,
                None => false,
            };
            if !file_contained {
                return Err(BootError::SegmentNotInImage);
            }
            if !is_canonical(p_vaddr) {
                return Err(BootError::VaddrNotCanonical);
            }
            if p_vaddr % PAGE_SIZE != 0 {
                return Err(BootError::VaddrNotAligned);
            }
            load_count += 1;
            index += 1;
        }
        if load_count == 0 {
            return Err(BootError::NoLoadSegments);
        }
        Ok(ElfImage {
            bytes,
            header,
            load_count,
        })
    }

    /// The validated nonzero entry point address.
    // CEP:WHAT: Returns the image entry point.
    // CEP:WHY: The boot handoff record and the page plan both carry the entry; the accessor keeps the single validated source.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The view was produced by a successful new.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: entry assertions across the test matrix.
    #[inline]
    pub const fn entry(&self) -> u64 {
        self.header.entry()
    }

    /// The number of program headers in the table.
    // CEP:WHAT: Returns the program-header count.
    // CEP:WHY: Diagnostics and proof harnesses bound phdr walks with the table's own count.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The view was produced by a successful new.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: count assertions across the test matrix.
    #[inline]
    pub const fn program_header_count(&self) -> u16 {
        self.header.phnum()
    }

    /// The number of PT_LOAD segments in the table (at least one).
    // CEP:WHAT: Returns the load-segment count.
    // CEP:WHY: The segment loader and relocation validator bound their walks over load segments; the count is validated to be nonzero at construction.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The view was produced by a successful new.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: segment-count assertions across the test matrix.
    #[inline]
    pub const fn load_segment_count(&self) -> u16 {
        self.load_count
    }

    /// The raw image bytes the view was validated over.
    // CEP:WHAT: Returns the borrowed image bytes.
    // CEP:WHY: The segment loader copies file bytes from the validated view's own slice; one accessor marks where the bytes leave the view (already structurally validated as a whole).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The slice is immutable for the view's lifetime (borrow-checked).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: copy-content assertions in tests/boot_tests.rs.
    #[inline]
    pub const fn image_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// The PT_LOAD segment at load order `index` (zero-based).
    ///
    /// Returns None when `index` is at or past the load-segment
    /// count. PT_NULL headers are skipped by this ordering.
    // CEP:ID: CS-d03
    // CEP:WHAT: Resolves the index-th PT_LOAD segment's geometry (vaddr, file offset, file and memory sizes) from the validated table, failing closed with None outside the load count.
    // CEP:WHY: design.md 2.2 ELF segment loader needs one authoritative segment-resolution path shared by the loader, the relocation validator, and diagnostics; the None contract keeps every consumer's index arithmetic panic-free (CIV-REQ-002).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns None for out-of-range indices; never panics (the phdr walk is bounded by the header-validated table and the reads are bounds-checked).
    // CEP:ASSUMES: The view was produced by a successful new; index counts PT_LOAD segments only.
    // CEP:COST: O(phnum) per query (a table walk to the index-th load segment); no allocation.
    // CEP:EVIDENCE: segment round-trip assertions in tests/boot_tests.rs; Kani harnesses proof_segment_load_transactional and proof_relocation_batch_transactional.
    // CEP:SECURITY: Resolves geometry from validated bytes only; a forged index cannot reach outside the validated table.
    pub fn load_segment(&self, index: u16) -> Option<crate::segment::LoadSegment> {
        let mut seen: u16 = 0;
        let mut cursor: u16 = 0;
        while cursor < self.header.phnum() {
            let base = (self.header.phoff() + u64::from(cursor) * PHENT_SIZE) as usize;
            let p_type = read_u32_le(self.bytes, base + P_TYPE_OFF)?;
            if p_type != PT_LOAD {
                cursor += 1;
                continue;
            }
            if seen == index {
                let vaddr = read_u64_le(self.bytes, base + P_VADDR_OFF)?;
                let offset = read_u64_le(self.bytes, base + P_OFFSET_OFF)?;
                let filesz = read_u64_le(self.bytes, base + P_FILESZ_OFF)?;
                let memsz = read_u64_le(self.bytes, base + P_MEMSZ_OFF)?;
                return Some(crate::segment::LoadSegment::new(
                    vaddr, offset, filesz, memsz,
                ));
            }
            seen += 1;
            cursor += 1;
        }
        None
    }
}
