//! opensk-core's key-value store, kept in 32-byte slots.
//!
//! Each value is sealed (on dabao: AES-KWP under the keystore's master key) together with its key
//! and a generation number, then written as one record over consecutive slots. The first slot of a
//! record is a header:
//!
//! | bytes  | content                                   |
//! |--------|-------------------------------------------|
//! | 0..2   | [`MAGIC`]                                 |
//! | 2..4   | key, little endian                        |
//! | 4..6   | length of the sealed plaintext            |
//! | 6..8   | length of the sealed data                 |
//! | 8..12  | generation, little endian                 |
//! | 12..32 | start of the sealed data                  |
//!
//! and the sealed data continues in the following slots. A slot that does not start a valid record
//! is free.
//!
//! Replacing a value writes the new record into free slots before erasing the header of the old
//! one, so losing power leaves either the old or the new value. If both survive, the one with the
//! higher generation wins at the next start. A replacement therefore needs room for the new record
//! while the old one still exists. Transactions are applied one update at a time, so they are not
//! atomic.
//!
//! The whole store is read and opened at start and kept in RAM; reads never touch the slots.

use std::collections::BTreeMap;
use std::vec::Vec;

use opensk_core::api::kv_store::{KeyValueStore, StoreError, StoreResult};

pub const SLOT_LEN: usize = 32;
pub const MAX_VALUE_LENGTH: usize = 1023;

const MAGIC: [u8; 2] = *b"FK";
const HEADER_LEN: usize = 12;
const BINDING_LEN: usize = 6;
const ERASED: [u8; SLOT_LEN] = [0; SLOT_LEN];

/// Where records are kept and how they are sealed.
pub trait SlotBackend {
    fn slot_count(&self) -> usize;
    fn read(&self, index: usize) -> StoreResult<[u8; SLOT_LEN]>;
    fn write(&mut self, index: usize, data: &[u8; SLOT_LEN]) -> StoreResult<()>;
    fn seal(&self, plaintext: &[u8]) -> StoreResult<Vec<u8>>;
    /// Returns [`StoreError::InvalidStorage`] if `sealed` was not produced by [`SlotBackend::seal`].
    fn open(&self, sealed: &[u8], plaintext_len: usize) -> StoreResult<Vec<u8>>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Record {
    start: usize,
    slots: usize,
    generation: u32,
}

struct Header {
    key: usize,
    plaintext_len: usize,
    sealed_len: usize,
    generation: u32,
}

impl Header {
    fn parse(slot: &[u8; SLOT_LEN]) -> Option<Header> {
        if slot[0..2] != MAGIC {
            return None;
        }
        let u16_at = |i: usize| u16::from_le_bytes([slot[i], slot[i + 1]]) as usize;
        Some(Header {
            key: u16_at(2),
            plaintext_len: u16_at(4),
            sealed_len: u16_at(6),
            generation: u32::from_le_bytes(slot[8..12].try_into().unwrap()),
        })
    }
}

fn slots_for(sealed_len: usize) -> usize {
    1 + sealed_len.saturating_sub(SLOT_LEN - HEADER_LEN).div_ceil(SLOT_LEN)
}

fn binding(key: usize, generation: u32) -> [u8; BINDING_LEN] {
    let mut binding = [0; BINDING_LEN];
    binding[0..2].copy_from_slice(&(key as u16).to_le_bytes());
    binding[2..6].copy_from_slice(&generation.to_le_bytes());
    binding
}

pub struct SlotStore<B: SlotBackend> {
    backend: B,
    values: BTreeMap<usize, (Record, Vec<u8>)>,
    used: Vec<bool>,
    /// Where the search for free slots starts, so that writes go round the whole range.
    cursor: usize,
}

impl<B: SlotBackend> SlotStore<B> {
    /// Reads every record from `backend`.
    pub fn load(backend: B) -> StoreResult<Self> {
        let count = backend.slot_count();
        let mut store = SlotStore { backend, values: BTreeMap::new(), used: vec![false; count], cursor: 0 };
        let mut index = 0;
        while index < count {
            match store.read_record(index)? {
                Some((key, record, value)) => {
                    index += record.slots;
                    store.cursor = index % count;
                    store.add_loaded(key, record, value)?;
                }
                None => index += 1,
            }
        }
        Ok(store)
    }

    fn read_record(&self, start: usize) -> StoreResult<Option<(usize, Record, Vec<u8>)>> {
        let header_slot = self.backend.read(start)?;
        let Some(header) = Header::parse(&header_slot) else { return Ok(None) };
        let slots = slots_for(header.sealed_len);
        if start + slots > self.used.len() || header.plaintext_len < BINDING_LEN {
            return Ok(None);
        }
        let mut sealed = Vec::with_capacity(slots * SLOT_LEN);
        sealed.extend_from_slice(&header_slot[HEADER_LEN..]);
        for index in start + 1..start + slots {
            sealed.extend_from_slice(&self.backend.read(index)?);
        }
        sealed.truncate(header.sealed_len);
        let mut plaintext = match self.backend.open(&sealed, header.plaintext_len) {
            Ok(plaintext) => plaintext,
            Err(StoreError::InvalidStorage) => return Ok(None),
            Err(e) => return Err(e),
        };
        if plaintext[..BINDING_LEN] != binding(header.key, header.generation) {
            return Ok(None);
        }
        let value = plaintext.split_off(BINDING_LEN);
        Ok(Some((header.key, Record { start, slots, generation: header.generation }, value)))
    }

    fn add_loaded(&mut self, key: usize, record: Record, value: Vec<u8>) -> StoreResult<()> {
        let stale = match self.values.get(&key) {
            Some((existing, _)) if existing.generation.wrapping_sub(record.generation) as i32 > 0 => {
                Some(record)
            }
            Some((existing, _)) => Some(*existing),
            None => None,
        };
        if stale != Some(record) {
            self.mark(&record, true);
            self.values.insert(key, (record, value));
        }
        if let Some(stale) = stale {
            self.erase(&stale)?;
        }
        Ok(())
    }

    fn mark(&mut self, record: &Record, used: bool) {
        self.used[record.start..record.start + record.slots].fill(used);
    }

    fn erase(&mut self, record: &Record) -> StoreResult<()> {
        self.backend.write(record.start, &ERASED)?;
        self.mark(record, false);
        Ok(())
    }

    fn allocate(&self, slots: usize) -> StoreResult<usize> {
        let count = self.used.len();
        (self.cursor..count)
            .chain(0..self.cursor)
            .find(|&start| start + slots <= count && self.used[start..start + slots].iter().all(|used| !used))
            .ok_or(StoreError::NoCapacity)
    }

    /// Returns how many slots are not used by any record.
    pub fn free_slots(&self) -> usize {
        self.used.iter().filter(|used| !**used).count()
    }
}

impl<B: SlotBackend> KeyValueStore for SlotStore<B> {
    fn find(&self, key: usize) -> StoreResult<Option<Vec<u8>>> {
        Ok(self.values.get(&key).map(|(_, value)| value.clone()))
    }

    fn insert(&mut self, key: usize, value: &[u8]) -> StoreResult<()> {
        if value.len() > MAX_VALUE_LENGTH || key > u16::MAX as usize {
            return Err(StoreError::InvalidArgument);
        }
        let old = self.values.get(&key);
        if old.is_some_and(|(_, old_value)| old_value == value) {
            return Ok(());
        }
        let old = old.map(|(record, _)| *record);
        let generation = old.map_or(1, |record| record.generation.wrapping_add(1));

        let mut plaintext = Vec::with_capacity(BINDING_LEN + value.len());
        plaintext.extend_from_slice(&binding(key, generation));
        plaintext.extend_from_slice(value);
        let sealed = self.backend.seal(&plaintext)?;
        if sealed.len() > u16::MAX as usize {
            return Err(StoreError::InvalidArgument);
        }
        let slots = slots_for(sealed.len());
        let start = self.allocate(slots)?;

        let (head, tail) = sealed.split_at(sealed.len().min(SLOT_LEN - HEADER_LEN));
        for (index, chunk) in (start + 1..).zip(tail.chunks(SLOT_LEN)) {
            let mut slot = [0; SLOT_LEN];
            slot[..chunk.len()].copy_from_slice(chunk);
            self.backend.write(index, &slot)?;
        }
        let mut header = [0; SLOT_LEN];
        header[0..2].copy_from_slice(&MAGIC);
        header[2..4].copy_from_slice(&(key as u16).to_le_bytes());
        header[4..6].copy_from_slice(&(plaintext.len() as u16).to_le_bytes());
        header[6..8].copy_from_slice(&(sealed.len() as u16).to_le_bytes());
        header[8..12].copy_from_slice(&generation.to_le_bytes());
        header[HEADER_LEN..HEADER_LEN + head.len()].copy_from_slice(head);
        self.backend.write(start, &header)?;

        let record = Record { start, slots, generation };
        self.mark(&record, true);
        self.cursor = (start + slots) % self.used.len();
        self.values.insert(key, (record, value.to_vec()));
        if let Some(old) = old {
            self.erase(&old)?;
        }
        Ok(())
    }

    fn remove(&mut self, key: usize) -> StoreResult<()> {
        if let Some((record, _)) = self.values.remove(&key) {
            self.erase(&record)?;
        }
        Ok(())
    }

    fn keys(&self) -> StoreResult<Vec<usize>> {
        Ok(self.values.keys().copied().collect())
    }

    fn max_value_length(&self) -> usize {
        MAX_VALUE_LENGTH
    }
}

#[cfg(test)]
mod test {
    use std::cell::Cell;
    use std::rc::Rc;

    use super::*;

    /// Slots in RAM, sealed with a toy cipher that has AES-KWP's sizes and detects corruption.
    #[derive(Clone)]
    struct RamSlots {
        slots: Rc<std::cell::RefCell<Vec<[u8; SLOT_LEN]>>>,
        writes: Rc<Cell<usize>>,
        /// Fail every write once this many have been done.
        fail_after: Rc<Cell<usize>>,
    }

    impl RamSlots {
        fn new(count: usize) -> Self {
            RamSlots {
                slots: Rc::new(std::cell::RefCell::new(vec![[0xff; SLOT_LEN]; count])),
                writes: Rc::new(Cell::new(0)),
                fail_after: Rc::new(Cell::new(usize::MAX)),
            }
        }
    }

    fn tag(data: &[u8]) -> [u8; 8] {
        let mut tag = [0xa6u8; 8];
        for (i, b) in data.iter().enumerate() {
            tag[i % 8] = tag[i % 8].rotate_left(3) ^ b ^ (i as u8);
        }
        tag
    }

    impl SlotBackend for RamSlots {
        fn slot_count(&self) -> usize {
            self.slots.borrow().len()
        }

        fn read(&self, index: usize) -> StoreResult<[u8; SLOT_LEN]> {
            Ok(self.slots.borrow()[index])
        }

        fn write(&mut self, index: usize, data: &[u8; SLOT_LEN]) -> StoreResult<()> {
            if self.writes.get() >= self.fail_after.get() {
                return Err(StoreError::StorageError);
            }
            self.writes.set(self.writes.get() + 1);
            self.slots.borrow_mut()[index] = *data;
            Ok(())
        }

        fn seal(&self, plaintext: &[u8]) -> StoreResult<Vec<u8>> {
            let mut padded = plaintext.to_vec();
            padded.resize(plaintext.len().div_ceil(8) * 8, 0);
            let mut sealed = tag(&padded).to_vec();
            sealed.extend(padded.iter().map(|b| b ^ 0x5c));
            Ok(sealed)
        }

        fn open(&self, sealed: &[u8], plaintext_len: usize) -> StoreResult<Vec<u8>> {
            if sealed.len() < 8 || sealed.len() % 8 != 0 {
                return Err(StoreError::InvalidStorage);
            }
            let padded: Vec<u8> = sealed[8..].iter().map(|b| b ^ 0x5c).collect();
            if tag(&padded)[..] != sealed[..8] || padded.len() < plaintext_len {
                return Err(StoreError::InvalidStorage);
            }
            Ok(padded[..plaintext_len].to_vec())
        }
    }

    #[test]
    fn test_slots_for() {
        assert_eq!(slots_for(16), 1);
        assert_eq!(slots_for(20), 1);
        assert_eq!(slots_for(21), 2);
        assert_eq!(slots_for(52), 2);
        assert_eq!(slots_for(53), 3);
    }

    #[test]
    fn test_insert_find_remove_reload() {
        let slots = RamSlots::new(64);
        let mut store = SlotStore::load(slots.clone()).unwrap();
        assert_eq!(store.free_slots(), 64);
        store.insert(3, &[1, 2, 3]).unwrap();
        store.insert(2047, &[7; 200]).unwrap();
        store.insert(20, &[]).unwrap();
        assert_eq!(store.find(3).unwrap(), Some(vec![1, 2, 3]));
        assert_eq!(store.find(4).unwrap(), None);

        let mut store = SlotStore::load(slots.clone()).unwrap();
        assert_eq!(store.keys().unwrap(), vec![3, 20, 2047]);
        assert_eq!(store.find(2047).unwrap(), Some(vec![7; 200]));
        assert_eq!(store.find(20).unwrap(), Some(vec![]));

        store.remove(2047).unwrap();
        store.remove(2047).unwrap();
        let store = SlotStore::load(slots).unwrap();
        assert_eq!(store.keys().unwrap(), vec![3, 20]);
    }

    #[test]
    fn test_replace_frees_old_record() {
        let slots = RamSlots::new(16);
        let mut store = SlotStore::load(slots.clone()).unwrap();
        for i in 0..100u8 {
            store.insert(5, &[i; 100]).unwrap();
        }
        assert_eq!(store.free_slots(), 16 - slots_for(8 + 112));
        let store = SlotStore::load(slots).unwrap();
        assert_eq!(store.find(5).unwrap(), Some(vec![99; 100]));
    }

    #[test]
    fn test_same_value_is_not_rewritten() {
        let slots = RamSlots::new(16);
        let mut store = SlotStore::load(slots.clone()).unwrap();
        store.insert(5, &[1; 40]).unwrap();
        let writes = slots.writes.get();
        store.insert(5, &[1; 40]).unwrap();
        assert_eq!(slots.writes.get(), writes);
    }

    #[test]
    fn test_writes_spread_over_slots() {
        let slots = RamSlots::new(32);
        let mut store = SlotStore::load(slots.clone()).unwrap();
        let mut starts = std::collections::BTreeSet::new();
        for i in 0..32u8 {
            store.insert(9, &[i; 4]).unwrap();
            starts.insert(store.values[&9].0.start);
        }
        assert_eq!(starts.len(), 32 / slots_for(8 + 16));
    }

    #[test]
    fn test_full() {
        let slots = RamSlots::new(4);
        let mut store = SlotStore::load(slots).unwrap();
        store.insert(1, &[0; 40]).unwrap();
        assert_eq!(store.insert(2, &[0; 40]), Err(StoreError::NoCapacity));
        assert_eq!(store.insert(1, &[1; 40]), Err(StoreError::NoCapacity));
        assert_eq!(store.find(1).unwrap(), Some(vec![0; 40]));
        assert_eq!(store.insert(1, &[0; MAX_VALUE_LENGTH + 1]), Err(StoreError::InvalidArgument));
    }

    #[test]
    fn test_interrupted_replace_keeps_one_value() {
        for fail_after in 0..4 {
            let slots = RamSlots::new(16);
            let mut store = SlotStore::load(slots.clone()).unwrap();
            store.insert(5, &[1; 40]).unwrap();
            slots.fail_after.set(slots.writes.get() + fail_after);
            let result = store.insert(5, &[2; 40]);
            slots.fail_after.set(usize::MAX);
            let store = SlotStore::load(slots.clone()).unwrap();
            let value = store.find(5).unwrap().unwrap();
            match fail_after {
                0..=2 => assert!(result.is_err() && value == vec![1; 40], "{fail_after}"),
                _ => assert!(result.is_err() && value == vec![2; 40], "{fail_after}"),
            }
            assert_eq!(store.free_slots(), 16 - slots_for(8 + 48));
        }
    }

    #[test]
    fn test_corrupt_record_is_dropped() {
        let slots = RamSlots::new(16);
        let mut store = SlotStore::load(slots.clone()).unwrap();
        store.insert(5, &[1; 40]).unwrap();
        store.insert(6, &[2; 40]).unwrap();
        let start = store.values[&5].0.start;
        slots.slots.borrow_mut()[start + 1][0] ^= 1;
        let store = SlotStore::load(slots).unwrap();
        assert_eq!(store.keys().unwrap(), vec![6]);
    }

    #[test]
    fn test_record_moved_to_other_key_is_rejected() {
        let slots = RamSlots::new(16);
        let mut store = SlotStore::load(slots.clone()).unwrap();
        store.insert(5, &[1; 4]).unwrap();
        let start = store.values[&5].0.start;
        slots.slots.borrow_mut()[start][2] = 6;
        let store = SlotStore::load(slots).unwrap();
        assert!(store.keys().unwrap().is_empty());
    }

    #[test]
    fn test_clear() {
        let slots = RamSlots::new(64);
        let mut store = SlotStore::load(slots.clone()).unwrap();
        for key in [1, 3, 19, 20, 1700, 2047] {
            store.insert(key, &[key as u8]).unwrap();
        }
        store.clear(20).unwrap();
        assert_eq!(store.keys().unwrap(), vec![1, 3, 19]);
        let store = SlotStore::load(slots).unwrap();
        assert_eq!(store.keys().unwrap(), vec![1, 3, 19]);
    }
}
