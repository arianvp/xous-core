//! The slots, sealing key and counters of the attestation CA (`opensk_core::ctap::ca`) in the
//! keystore, and its randomness from the TRNG.

use bao1x_api::offsets::dabao::{APP_CA_COUNTERS, APP_CA_INDICES};
use bao1x_hal_service::trng::Trng;
use fido_attestation::authority::{Platform, MAX_TREES, SLOTS, SLOT_LENGTH};
use fido_attestation::Result;
use keystore::Keystore;

const _: () = assert!(APP_CA_INDICES.end - APP_CA_INDICES.start == SLOTS);
const _: () = assert!(APP_CA_COUNTERS.end - APP_CA_COUNTERS.start == MAX_TREES);

pub struct CaPlatform {
    keystore: Keystore,
    trng: Trng,
}

impl CaPlatform {
    pub fn new(xns: &xous_names::XousNames) -> Self {
        CaPlatform {
            keystore: Keystore::new_key(xns, "dabao-fido-ca"),
            trng: Trng::new(xns).expect("couldn't connect to the TRNG"),
        }
    }
}

impl Platform for CaPlatform {
    fn read_slot(&mut self, index: usize) -> Result<[u8; SLOT_LENGTH]> {
        assert!(index < SLOTS);
        self.keystore
            .read_app_key(APP_CA_INDICES.start + index)
            .map_err(|e| format!("couldn't read slot {index}: {e:?}").into())
    }

    fn write_slot(&mut self, index: usize, data: &[u8; SLOT_LENGTH]) -> Result<()> {
        assert!(index < SLOTS);
        self.keystore
            .write_app_key(APP_CA_INDICES.start + index, data)
            .map_err(|e| format!("couldn't write slot {index}: {e:?}").into())
    }

    fn seal(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        self.keystore.wrap_key(data).map_err(|e| format!("couldn't seal: {e:?}").into())
    }

    fn open(&mut self, sealed: &[u8], length: usize) -> Result<Vec<u8>> {
        self.keystore.unwrap_key(sealed, length).map_err(|e| format!("couldn't open: {e:?}").into())
    }

    fn counter(&mut self, tree: usize) -> Result<u32> {
        assert!(tree < MAX_TREES);
        self.keystore
            .get_owc(APP_CA_COUNTERS.start + tree)
            .map_err(|e| format!("couldn't read the counter of tree {tree}: {e:?}").into())
    }

    fn increment_counter(&mut self, tree: usize) -> Result<()> {
        assert!(tree < MAX_TREES);
        // Safety: APP_CA_COUNTERS holds a counter for each tree, and only the CA uses them.
        unsafe { self.keystore.inc_owc(APP_CA_COUNTERS.start + tree) }
            .map_err(|e| format!("couldn't increment the counter of tree {tree}: {e:?}").into())
    }

    fn fill_random(&mut self, buffer: &mut [u8]) -> Result<()> {
        self.trng.fill_bytes_via_next(buffer);
        Ok(())
    }
}
