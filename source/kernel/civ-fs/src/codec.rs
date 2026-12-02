// CEP:FILE: source/kernel/civ-fs/src/codec.rs
// CEP:WHAT: Panic-free little-endian field codec for the CIVFS on-disk structures: bounds-checked reads and writes of u16 and u32 fields at named offsets.
// CEP:WHY: design.md 6.3 on-disk format requires little-endian field layout with named offset constants, and the fail-closed law requires that no field read or write on untrusted bytes can panic (threat model TM-1, TM-2); every codec returns Option so callers convert a short buffer into a typed error.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: A slice too short for the field yields None; callers map that to the typed FsError of their layer; no panic path exists on any input.
// CEP:ASSUMES: Offsets and lengths arrive as usize from named constants; endianness is little-endian on disk and documented per field in the owning module.
// CEP:COST: O(1) per field; a bounds check, a fixed-size array copy, and a byte swap on big-endian hosts; no branches beyond the bounds check.
// CEP:EVIDENCE: the codec underpins every parse path pinned by tests/fs_tests.rs and the Kani harnesses in src/proofs_*.rs (panic freedom over symbolic inputs).
// CEP:SECURITY: Reads untrusted on-disk bytes without trusting their length (threat model TM-1).

//! Little-endian field codec for the on-disk structures.

/// Field length of an on-disk u16.
pub const U16_FIELD_LEN: usize = 2;
/// Field length of an on-disk u32.
pub const U32_FIELD_LEN: usize = 4;

/// Reads a little-endian u16 field at a byte offset.
///
/// Returns `None` when the slice is shorter than the field at the offset;
/// callers translate that into a typed error. Total over every input; no
/// panic path.
///
/// Cost: O(1); one bounds check and one fixed-size copy.
// CEP:WHAT: Reads a little-endian u16 field at a byte offset.
// CEP:WHY: The on-disk format (design.md 6.3) stores every multi-byte field little-endian at a named offset; a bounds-checked read keeps untrusted buffers panic-free.
// CEP:STATUS: complete
// CEP:FAILURE: Returns None when the slice is shorter than the field at the offset; callers translate that into a typed FsError.
// CEP:ASSUMES: The offset is a named constant of the owning layout.
// CEP:COST: O(1); one bounds check and one fixed-size copy.
// CEP:EVIDENCE: exercised by every superblock, inode, directory, and journal parse in this crate.
// CEP:SECURITY: Untrusted bytes are read only after the length check (threat model TM-1).
pub fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let field: [u8; U16_FIELD_LEN] = bytes
        .get(offset..offset.checked_add(U16_FIELD_LEN)?)?
        .try_into()
        .ok()?;
    Some(u16::from_le_bytes(field))
}

/// Reads a little-endian u32 field at a byte offset.
///
/// Returns `None` when the slice is shorter than the field at the offset;
/// callers translate that into a typed error. Total over every input; no
/// panic path.
///
/// Cost: O(1); one bounds check and one fixed-size copy.
// CEP:WHAT: Reads a little-endian u32 field at a byte offset.
// CEP:WHY: The on-disk format (design.md 6.3) stores every multi-byte field little-endian at a named offset; a bounds-checked read keeps untrusted buffers panic-free.
// CEP:STATUS: complete
// CEP:FAILURE: Returns None when the slice is shorter than the field at the offset; callers translate that into a typed FsError.
// CEP:ASSUMES: The offset is a named constant of the owning layout.
// CEP:COST: O(1); one bounds check and one fixed-size copy.
// CEP:EVIDENCE: exercised by every superblock, inode, directory, and journal parse in this crate.
// CEP:SECURITY: Untrusted bytes are read only after the length check (threat model TM-1).
pub fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let field: [u8; U32_FIELD_LEN] = bytes
        .get(offset..offset.checked_add(U32_FIELD_LEN)?)?
        .try_into()
        .ok()?;
    Some(u32::from_le_bytes(field))
}

/// Writes a little-endian u16 field at a byte offset.
///
/// Returns `None` when the slice is too short for the field at the offset;
/// callers translate that into a typed error. Total over every input; no
/// panic path.
///
/// Cost: O(1); one bounds check and one fixed-size copy.
// CEP:WHAT: Writes a little-endian u16 field at a byte offset.
// CEP:WHY: The format path (design.md 6.3) encodes fields little-endian at named offsets; a bounds-checked write keeps caller buffers panic-free.
// CEP:STATUS: complete
// CEP:FAILURE: Returns None when the slice is too short for the field at the offset; callers translate that into a typed FsError.
// CEP:ASSUMES: The offset is a named constant of the owning layout.
// CEP:COST: O(1); one bounds check and one fixed-size copy.
// CEP:EVIDENCE: exercised by the superblock and inode encode paths pinned in tests/fs_tests.rs.
// CEP:SECURITY: Writes only into caller-provided buffers after the length check.
pub fn write_u16_le(bytes: &mut [u8], offset: usize, value: u16) -> Option<()> {
    let field = value.to_le_bytes();
    let target = bytes.get_mut(offset..offset.checked_add(U16_FIELD_LEN)?)?;
    target.copy_from_slice(&field);
    Some(())
}

/// Writes a little-endian u32 field at a byte offset.
///
/// Returns `None` when the slice is too short for the field at the offset;
/// callers translate that into a typed error. Total over every input; no
/// panic path.
///
/// Cost: O(1); one bounds check and one fixed-size copy.
// CEP:WHAT: Writes a little-endian u32 field at a byte offset.
// CEP:WHY: The format path (design.md 6.3) encodes fields little-endian at named offsets; a bounds-checked write keeps caller buffers panic-free.
// CEP:STATUS: complete
// CEP:FAILURE: Returns None when the slice is too short for the field at the offset; callers translate that into a typed FsError.
// CEP:ASSUMES: The offset is a named constant of the owning layout.
// CEP:COST: O(1); one bounds check and one fixed-size copy.
// CEP:EVIDENCE: exercised by the superblock and inode encode paths pinned in tests/fs_tests.rs.
// CEP:SECURITY: Writes only into caller-provided buffers after the length check.
pub fn write_u32_le(bytes: &mut [u8], offset: usize, value: u32) -> Option<()> {
    let field = value.to_le_bytes();
    let target = bytes.get_mut(offset..offset.checked_add(U32_FIELD_LEN)?)?;
    target.copy_from_slice(&field);
    Some(())
}
