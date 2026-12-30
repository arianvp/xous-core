//! The persistent key-value store that CTAP keeps its state in.
//!
//! Keys are the small integers listed in `ctap::storage::key`. Values are byte strings of at most
//! [`KeyValueStore::max_value_length`] bytes; longer data is split over consecutive keys by
//! `ctap::fragment`.

use std::borrow::Borrow;
use std::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// The arguments are invalid, e.g. a value is longer than the maximum value length.
    InvalidArgument,

    /// There is not enough space left for the operation.
    NoCapacity,

    /// The storage reached the end of its lifetime.
    NoLifetime,

    /// The underlying storage failed.
    StorageError,

    /// The stored data is corrupt.
    InvalidStorage,
}

pub type StoreResult<T> = Result<T, StoreError>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreUpdate<ByteSlice: Borrow<[u8]>> {
    Insert { key: usize, value: ByteSlice },
    Remove { key: usize },
}

pub trait KeyValueStore {
    /// Returns the value of `key`, if it has one.
    fn find(&self, key: usize) -> StoreResult<Option<Vec<u8>>>;

    /// Sets the value of `key`, replacing any previous value.
    fn insert(&mut self, key: usize, value: &[u8]) -> StoreResult<()>;

    /// Removes the value of `key`. Removing a key without a value is not an error.
    fn remove(&mut self, key: usize) -> StoreResult<()>;

    /// Returns all keys that have a value, in no particular order.
    fn keys(&self) -> StoreResult<Vec<usize>>;

    /// Returns the maximum length in bytes of a single value.
    fn max_value_length(&self) -> usize;

    /// Applies `updates` in order.
    ///
    /// Implementations that can make this atomic should, the default applies them one by one.
    fn transaction<ByteSlice: Borrow<[u8]>>(
        &mut self,
        updates: &[StoreUpdate<ByteSlice>],
    ) -> StoreResult<()> {
        for update in updates {
            match update {
                StoreUpdate::Insert { key, value } => self.insert(*key, value.borrow())?,
                StoreUpdate::Remove { key } => self.remove(*key)?,
            }
        }
        Ok(())
    }

    /// Removes the values of all keys from `min_key` on.
    fn clear(&mut self, min_key: usize) -> StoreResult<()> {
        for key in self.keys()? {
            if key >= min_key {
                self.remove(key)?;
            }
        }
        Ok(())
    }
}

/// A store that lives in RAM only, for tests.
#[cfg(any(test, feature = "std"))]
#[derive(Default)]
pub struct MemoryStore {
    map: std::collections::BTreeMap<usize, Vec<u8>>,
}

#[cfg(any(test, feature = "std"))]
impl MemoryStore {
    /// Values longer than this are rejected, so tests exercise fragmentation.
    pub const MAX_VALUE_LENGTH: usize = 1023;
}

#[cfg(any(test, feature = "std"))]
impl KeyValueStore for MemoryStore {
    fn find(&self, key: usize) -> StoreResult<Option<Vec<u8>>> {
        Ok(self.map.get(&key).cloned())
    }

    fn insert(&mut self, key: usize, value: &[u8]) -> StoreResult<()> {
        if value.len() > Self::MAX_VALUE_LENGTH {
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
        Self::MAX_VALUE_LENGTH
    }
}
