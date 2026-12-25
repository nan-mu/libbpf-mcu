//! Host stand-in for `helper_dispatcher`.
//!
//! The firmware identifies a map by its VMR address and keeps the bytes elsewhere.
//! This model does the same split. The bytes at the VMR are a descriptor.
//! `storage` is the address of the values. It is not the VMR.

pub const HELPER: u32 = 0x4038_0000;
pub const MAP_MAGIC: u32 = u32::from_le_bytes(*b"MAP1");
pub const KIND_ARRAY: u32 = 1;
pub const KIND_HASH: u32 = 2;

pub fn write_map(
    mem: &mut [u8],
    at: u32,
    kind: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    storage: u32,
) -> Result<(), String> {
    let at = at as usize;
    if at
        .checked_add(24)
        .map(|end| end > mem.len())
        .unwrap_or(true)
    {
        return Err("map descriptor does not fit".into());
    }
    put_u32(mem, at, MAP_MAGIC);
    put_u32(mem, at + 4, kind);
    put_u32(mem, at + 8, key_size);
    put_u32(mem, at + 12, value_size);
    put_u32(mem, at + 16, max_entries);
    put_u32(mem, at + 20, storage);
    Ok(())
}

pub fn dispatch(mem: &mut [u8], args: [u32; 6]) -> u32 {
    let [id, map, key, value, _flags, _] = args;
    match id {
        1 => lookup(mem, map, key).unwrap_or(0),
        2 => update(mem, map, key, value).unwrap_or(u32::MAX),
        3 => delete(mem, map, key).unwrap_or(u32::MAX),
        5 | 6 | 28 => 0,
        // Note: helper id 65 (bpf_xdp_adjust_tail) is not modeled in this host stand-in.
        _ => u32::MAX,
    }
}

fn lookup(mem: &mut [u8], map: u32, key: u32) -> Option<u32> {
    let desc = desc(mem, map)?;
    match desc.kind {
        KIND_ARRAY => {
            let index = get_u32(mem, key)?;
            if index >= desc.max_entries {
                return Some(0);
            }
            desc.storage
                .checked_add(index.checked_mul(desc.value_size)?)
        }
        KIND_HASH => {
            let slot = find_hash(mem, &desc, key, false)?;
            let value = hash_value(&desc, slot)?;
            byte_range(mem, value, desc.value_size)?;
            Some(value)
        }
        _ => Some(0),
    }
}

fn update(mem: &mut [u8], map: u32, key: u32, value: u32) -> Option<u32> {
    let desc = desc(mem, map)?;
    match desc.kind {
        KIND_ARRAY => {
            let index = get_u32(mem, key)?;
            if index >= desc.max_entries {
                return Some(u32::MAX);
            }
            let dst = desc
                .storage
                .checked_add(index.checked_mul(desc.value_size)?)?;
            copy_bytes(mem, value, dst, desc.value_size)?;
            Some(0)
        }
        KIND_HASH => {
            let slot = find_hash(mem, &desc, key, true)?;
            let dst = hash_value(&desc, slot)?;
            if get_u32(mem, slot)? == 0 {
                // The source can overlap the new key. Snapshot it before any
                // write and publish the slot only after both copies succeed.
                let src = byte_range(mem, value, desc.value_size)?;
                let dst = byte_range(mem, dst, desc.value_size)?;
                let bytes = mem[src].to_vec();
                copy_bytes(mem, key, slot.checked_add(4)?, desc.key_size)?;
                mem[dst].copy_from_slice(&bytes);
                put_u32(mem, slot as usize, 1);
            } else {
                copy_bytes(mem, value, dst, desc.value_size)?;
            }
            Some(0)
        }
        _ => Some(u32::MAX),
    }
}

fn delete(mem: &mut [u8], map: u32, key: u32) -> Option<u32> {
    let desc = desc(mem, map)?;
    if desc.kind != KIND_HASH {
        return Some(u32::MAX);
    }
    let slot = find_hash(mem, &desc, key, false)?;
    put_u32(mem, slot as usize, 0);
    Some(0)
}

struct Desc {
    kind: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    storage: u32,
}

fn desc(mem: &[u8], map: u32) -> Option<Desc> {
    if get_u32(mem, map)? != MAP_MAGIC {
        return None;
    }
    Some(Desc {
        kind: get_u32(mem, map.checked_add(4)?)?,
        key_size: get_u32(mem, map.checked_add(8)?)?,
        value_size: get_u32(mem, map.checked_add(12)?)?,
        max_entries: get_u32(mem, map.checked_add(16)?)?,
        storage: get_u32(mem, map.checked_add(20)?)?,
    })
}

/// Read a u32 from the test model's ARRAY using its actual descriptor stride.
pub(crate) fn read_array_u32(mem: &[u8], map: u32, key: u32) -> Option<u32> {
    let layout = desc(mem, map)?;
    if layout.kind != KIND_ARRAY
        || layout.key_size != 4
        || layout.value_size < 4
        || key >= layout.max_entries
    {
        return None;
    }
    get_u32(
        mem,
        layout
            .storage
            .checked_add(key.checked_mul(layout.value_size)?)?,
    )
}

/// Return the flag address of a matching slot, or the first vacancy for insertion.
fn find_hash(mem: &[u8], desc: &Desc, key: u32, insert: bool) -> Option<u32> {
    let stride = hash_stride(desc)?;
    let key = &mem[byte_range(mem, key, desc.key_size)?];
    let mut empty = None;
    for i in 0..desc.max_entries {
        let slot = desc.storage.checked_add(i.checked_mul(stride)?)?;
        if get_u32(mem, slot)? == 0 {
            if insert && empty.is_none() {
                empty = Some(slot);
            }
            continue;
        }
        let stored = byte_range(mem, slot.checked_add(4)?, desc.key_size)?;
        if &mem[stored] == key {
            return Some(slot);
        }
    }
    empty
}

fn hash_value(desc: &Desc, slot: u32) -> Option<u32> {
    slot.checked_add(4)?.checked_add(align4(desc.key_size)?)
}

fn hash_stride(desc: &Desc) -> Option<u32> {
    hash_value(desc, 0)?.checked_add(align4(desc.value_size)?)
}

fn align4(n: u32) -> Option<u32> {
    Some(n.checked_add(3)? & !3)
}

fn byte_range(mem: &[u8], addr: u32, len: u32) -> Option<std::ops::Range<usize>> {
    let end = addr.checked_add(len)? as usize;
    (end <= mem.len()).then_some(addr as usize..end)
}

fn copy_bytes(mem: &mut [u8], src: u32, dst: u32, len: u32) -> Option<()> {
    let src = byte_range(mem, src, len)?;
    let dst = byte_range(mem, dst, len)?;
    mem.copy_within(src, dst.start);
    Some(())
}

fn get_u32(mem: &[u8], addr: u32) -> Option<u32> {
    let bytes: [u8; 4] = mem[byte_range(mem, addr, 4)?].try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn put_u32(mem: &mut [u8], addr: usize, value: u32) {
    mem[addr..addr + 4].copy_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delete_rejects_out_of_bounds_key() {
        let mut mem = vec![0u8; 64];
        write_map(&mut mem, 0, KIND_HASH, 4, 4, 1, 32).unwrap();
        // Mark the slot as occupied so delete would compare against key.
        put_u32(&mut mem, 32, 1);
        assert_eq!(dispatch(&mut mem, [3, 0, 62, 0, 0, 0]), u32::MAX);
        assert_eq!(dispatch(&mut mem, [3, 0, u32::MAX, 0, 0, 0]), u32::MAX);
        // Slot stays intact on rejected delete.
        assert_eq!(get_u32(&mem, 32), Some(1));
    }

    #[test]
    fn hash_insert_does_not_mark_slot_when_key_copy_fails() {
        let mut mem = vec![0u8; 40];
        // Storage fits only the 4-byte flag and half of the 8-byte key.
        write_map(&mut mem, 0, KIND_HASH, 8, 4, 1, 32).unwrap();
        assert_eq!(dispatch(&mut mem, [2, 0, 24, 28, 0, 0]), u32::MAX);
        assert_eq!(get_u32(&mem, 32), Some(0));
    }

    #[test]
    fn copy_bytes_handles_overlap() {
        let mut mem = vec![1, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(copy_bytes(&mut mem, 0, 2, 4), Some(()));
        assert_eq!(mem, vec![1, 2, 1, 2, 3, 4, 7, 8]);
    }

    #[test]
    fn hash_update_does_not_mark_slot_when_value_copy_fails() {
        // Invalid source, then a destination with room for the flag and key only.
        for (len, value) in [(64, 62), (42, 28)] {
            let mut mem = vec![0u8; len];
            write_map(&mut mem, 0, KIND_HASH, 4, 4, 1, 32).unwrap();
            put_u32(&mut mem, 24, 7);
            let before = mem.clone();
            assert_eq!(dispatch(&mut mem, [2, 0, 24, value, 0, 0]), u32::MAX);
            assert_eq!(mem, before);
            assert_eq!(dispatch(&mut mem, [1, 0, 24, 0, 0, 0]), 0);
        }
    }

    #[test]
    fn hash_insert_reads_value_before_overwriting_aliased_key_storage() {
        let mut mem = vec![0u8; 64];
        write_map(&mut mem, 0, KIND_HASH, 3, 4, 1, 32).unwrap();
        put_u32(&mut mem, 24, 7);
        put_u32(&mut mem, 36, 42);
        assert_eq!(dispatch(&mut mem, [2, 0, 24, 36, 0, 0]), 0);
        assert_eq!(dispatch(&mut mem, [1, 0, 24, 0, 0, 0]), 40);
        assert_eq!(get_u32(&mem, 40), Some(42));
        let before = mem.clone();
        assert_eq!(dispatch(&mut mem, [2, 0, 24, 63, 0, 0]), u32::MAX);
        assert_eq!(mem, before);
        assert_eq!(dispatch(&mut mem, [3, 0, 24, 0, 0, 0]), 0);
        assert_eq!(dispatch(&mut mem, [1, 0, 24, 0, 0, 0]), 0);
    }

    #[test]
    fn align4_and_hash_stride_reject_overflow() {
        assert_eq!(align4(u32::MAX), None);
        assert_eq!(align4(u32::MAX - 2), None);
        let mut mem = vec![0u8; 64];
        assert_eq!(align4(u32::MAX - 3), Some(u32::MAX - 3));
        for (key, value) in [(u32::MAX, 4), (4, u32::MAX), (4, u32::MAX - 7)] {
            write_map(&mut mem, 0, KIND_HASH, key, value, 1, 32).unwrap();
            assert_eq!(hash_stride(&desc(&mem, 0).unwrap()), None);
            assert_eq!(dispatch(&mut mem, [1, 0, 24, 0, 0, 0]), 0);
            assert_eq!(dispatch(&mut mem, [3, 0, 24, 0, 0, 0]), u32::MAX);
        }
    }

    #[test]
    fn hash_slot_overflow_cannot_alias_the_descriptor() {
        let mut mem = vec![0u8; 64];
        // A wrapping second slot would land at 16, treating max_entries as
        // the used flag and the storage address as the matching key.
        write_map(&mut mem, 0, KIND_HASH, 4, 0xffff_ffe8, 2, 32).unwrap();
        put_u32(&mut mem, 24, 32);
        let before = mem.clone();
        assert_eq!(dispatch(&mut mem, [1, 0, 24, 0, 0, 0]), 0);
        assert_eq!(dispatch(&mut mem, [2, 0, 24, 28, 0, 0]), u32::MAX);
        assert_eq!(dispatch(&mut mem, [3, 0, 24, 0, 0, 0]), u32::MAX);
        assert_eq!(mem, before);
    }
}
