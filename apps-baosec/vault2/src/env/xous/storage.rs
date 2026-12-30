#![cfg_attr(rustfmt, rustfmt_skip)]
// Copyright2019-2021 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use crate::api::kv_store::{KeyValueStore, StoreError, StoreResult, StoreUpdate};
use crate::api::upgrade_storage::{StorageResult as UpgradeResult, UpgradeStorage};
use persistent_store::{Storage, StorageIndex, StorageResult, Store};
use std::borrow::{Borrow, Cow};

/// opensk-core's key-value store, kept in the PDDB by vault2's `persistent_store`.
pub struct PddbStore(Store<XousStorage>);

impl PddbStore {
    pub fn new() -> Self {
        PddbStore(Store::new(XousStorage {}).ok().unwrap())
    }
}

fn store_error(error: persistent_store::StoreError) -> StoreError {
    match error {
        persistent_store::StoreError::InvalidArgument => StoreError::InvalidArgument,
        persistent_store::StoreError::NoCapacity => StoreError::NoCapacity,
        persistent_store::StoreError::NoLifetime => StoreError::NoLifetime,
        persistent_store::StoreError::StorageError => StoreError::StorageError,
        persistent_store::StoreError::InvalidStorage => StoreError::InvalidStorage,
    }
}

impl KeyValueStore for PddbStore {
    fn find(&self, key: usize) -> StoreResult<Option<Vec<u8>>> {
        self.0.find(key).map_err(store_error)
    }

    fn insert(&mut self, key: usize, value: &[u8]) -> StoreResult<()> {
        self.0.insert(key, value).map_err(store_error)
    }

    fn remove(&mut self, key: usize) -> StoreResult<()> {
        self.0.remove(key).map_err(store_error)
    }

    fn keys(&self) -> StoreResult<Vec<usize>> {
        self.0
            .iter()
            .map_err(store_error)?
            .map(|handle| handle.map(|handle| handle.get_key()).map_err(store_error))
            .collect()
    }

    fn max_value_length(&self) -> usize {
        self.0.max_value_length()
    }

    fn transaction<ByteSlice: Borrow<[u8]>>(&mut self, updates: &[StoreUpdate<ByteSlice>]) -> StoreResult<()> {
        let updates: Vec<persistent_store::StoreUpdate<&[u8]>> = updates
            .iter()
            .map(|update| match update {
                StoreUpdate::Insert { key, value } => {
                    persistent_store::StoreUpdate::Insert { key: *key, value: value.borrow() }
                }
                StoreUpdate::Remove { key } => persistent_store::StoreUpdate::Remove { key: *key },
            })
            .collect();
        self.0.transaction(&updates).map_err(store_error)
    }

    fn clear(&mut self, min_key: usize) -> StoreResult<()> {
        self.0.clear(min_key).map_err(store_error)
    }
}

pub struct XousStorage {
}

impl XousStorage {
    /// Dummy shim; actual write layer is implemented using the PDDB
    pub fn new() -> StorageResult<XousStorage> {
        Ok(XousStorage {  })
    }
}

impl Storage for XousStorage {
    fn word_size(&self) -> usize {
        1
    }

    fn page_size(&self) -> usize {
        4096
    }

    fn num_pages(&self) -> usize {
        bao1x_hal::board::PDDB_LEN as usize / 4096
    }

    fn max_word_writes(&self) -> usize {
        100_000
    }

    fn max_page_erases(&self) -> usize {
        100_000
    }

    fn read_slice(&self, _index: StorageIndex, _length: usize) -> StorageResult<Cow<'_, [u8]>> {
        unimplemented!()
    }

    fn write_slice(&mut self, _index: StorageIndex, _value: &[u8]) -> StorageResult<()> {
        unimplemented!()
    }

    fn erase_page(&mut self, _page: usize) -> StorageResult<()> {
        unimplemented!()
    }
}

pub struct XousUpgradeStorage {
}
impl UpgradeStorage for XousUpgradeStorage {
    fn write_bundle(&mut self, _offset: usize, _data: Vec<u8>) -> UpgradeResult<()> {
        unimplemented!()
    }
    fn bundle_identifier(&self) -> u32 {
        unimplemented!()
    }
    fn running_firmware_version(&self) -> u64 {
        unimplemented!()
    }
}