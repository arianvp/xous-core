//! Values split over a range of consecutive keys, for data longer than the store's maximum value
//! length.

use core::cmp;
use core::ops::Range;
use std::vec::Vec;

use crate::api::kv_store::{KeyValueStore, StoreError, StoreResult, StoreUpdate};

/// Reads `range` of the bytes stored in `keys`, or `None` if nothing is stored.
pub fn read_range(
    store: &impl KeyValueStore,
    keys: &Range<usize>,
    range: Range<usize>,
) -> StoreResult<Option<Vec<u8>>> {
    if range.end < range.start {
        return Err(StoreError::InvalidArgument);
    }
    let fragments = fragments(store, keys)?;
    if fragments.is_empty() {
        return Ok(None);
    }
    let mut result = Vec::with_capacity(range.len());
    let mut offset = 0;
    for fragment in fragments {
        let start = range.start.saturating_sub(offset);
        let end = cmp::min(range.end.saturating_sub(offset), fragment.len());
        offset += fragment.len();
        if start < end {
            result.extend(&fragment[start..end]);
        }
    }
    Ok(Some(result))
}

/// Stores `value` in `keys`, only writing the fragments that change.
pub fn write(store: &mut impl KeyValueStore, keys: &Range<usize>, value: &[u8]) -> StoreResult<()> {
    let fragments = fragments(store, keys)?;
    let mut chunks = value.chunks(store.max_value_length());
    let mut updates = Vec::with_capacity(keys.len());
    for (pos, key) in keys.clone().enumerate() {
        match (fragments.get(pos), chunks.next()) {
            (None, None) => (),
            (Some(_), None) => updates.push(StoreUpdate::Remove { key }),
            (Some(old), Some(new)) if old.as_slice() == new => (),
            (_, Some(new)) => updates.push(StoreUpdate::Insert { key, value: new }),
        }
    }
    if chunks.next().is_some() {
        return Err(StoreError::InvalidArgument);
    }
    store.transaction(&updates)
}

/// Returns the stored fragments in key order. They must occupy a prefix of `keys`.
fn fragments(store: &impl KeyValueStore, keys: &Range<usize>) -> StoreResult<Vec<Vec<u8>>> {
    let mut present: Vec<usize> = store.keys()?.into_iter().filter(|key| keys.contains(key)).collect();
    present.sort_unstable();
    let mut fragments = Vec::with_capacity(present.len());
    for (key, expected) in present.into_iter().zip(keys.clone()) {
        if key != expected {
            return Err(StoreError::InvalidStorage);
        }
        fragments.push(store.find(key)?.ok_or(StoreError::InvalidStorage)?);
    }
    Ok(fragments)
}

#[cfg(test)]
mod test {
    use std::collections::BTreeMap;

    use super::*;

    struct MapStore {
        map: BTreeMap<usize, Vec<u8>>,
        max_value_length: usize,
    }

    impl KeyValueStore for MapStore {
        fn find(&self, key: usize) -> StoreResult<Option<Vec<u8>>> {
            Ok(self.map.get(&key).cloned())
        }

        fn insert(&mut self, key: usize, value: &[u8]) -> StoreResult<()> {
            if value.len() > self.max_value_length {
                return Err(StoreError::InvalidArgument);
            }
            self.map.insert(key, value.to_vec());
            Ok(())
        }

        fn remove(&mut self, key: usize) -> StoreResult<()> {
            self.map.remove(&key);
            Ok(())
        }

        fn keys(&self) -> StoreResult<Vec<usize>> {
            Ok(self.map.keys().copied().collect())
        }

        fn max_value_length(&self) -> usize {
            self.max_value_length
        }
    }

    fn store() -> MapStore {
        MapStore { map: BTreeMap::new(), max_value_length: 4 }
    }

    #[test]
    fn test_write_read() {
        let mut store = store();
        let keys = 10..14;
        assert_eq!(read_range(&store, &keys, 0..5), Ok(None));

        let value: Vec<u8> = (0..10).collect();
        write(&mut store, &keys, &value).unwrap();
        assert_eq!(store.map.len(), 3);
        assert_eq!(read_range(&store, &keys, 0..10), Ok(Some(value.clone())));
        assert_eq!(read_range(&store, &keys, 3..7), Ok(Some(value[3..7].to_vec())));
        assert_eq!(read_range(&store, &keys, 8..20), Ok(Some(value[8..].to_vec())));

        write(&mut store, &keys, &value[..5]).unwrap();
        assert_eq!(store.map.len(), 2);
        assert_eq!(read_range(&store, &keys, 0..10), Ok(Some(value[..5].to_vec())));

        write(&mut store, &keys, &[]).unwrap();
        assert!(store.map.is_empty());
    }

    #[test]
    fn test_write_too_long() {
        let mut store = store();
        assert_eq!(write(&mut store, &(0..2), &[0; 9]), Err(StoreError::InvalidArgument));
        assert!(store.map.is_empty());
    }

    #[test]
    fn test_read_with_gap() {
        let mut store = store();
        store.insert(1, &[0; 4]).unwrap();
        assert_eq!(read_range(&store, &(0..4), 0..4), Err(StoreError::InvalidStorage));
    }
}
