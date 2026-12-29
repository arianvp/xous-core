#![cfg_attr(rustfmt, rustfmt_skip)]
// Copyright2022 Google LLC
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

use self::upgrade_storage::BufferUpgradeStorage;
use crate::api::attestation_store::AttestationStore;
use crate::api::connection::{HidConnection, SendOrRecvResult, SendOrRecvStatus};
use crate::api::customization::DEFAULT_CUSTOMIZATION;
use crate::api::firmware_protection::FirmwareProtection;
use crate::api::user_presence::{UserPresence, UserPresenceResult};
#[cfg(feature = "ca")]
use fido_attestation::authority::CertificateAuthority;
use crate::api::{attestation_store, key_store};
use crate::env::Env;
use customization::TestCustomization;
use std::time::Duration;
use crate::api::kv_store::MemoryStore;
use ctap_crypto::rng256::Rng256;

pub mod customization;
mod upgrade_storage;

pub struct TestEnv {
    rng: TestRng256,
    user_presence: TestUserPresence,
    store: MemoryStore,
    upgrade_storage: Option<BufferUpgradeStorage>,
    customization: TestCustomization,
    #[cfg(feature = "ca")]
    certificate_authority: Option<Box<dyn CertificateAuthority>>,
}

/// A deterministic generator (SplitMix64), for tests only.
pub struct TestRng256 {
    state: u64,
}

impl TestRng256 {
    pub fn seed_from_u64(&mut self, state: u64) {
        self.state = state;
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

impl Rng256 for TestRng256 {
    fn gen_uniform_u8x32(&mut self) -> [u8; 32] {
        let mut result = [0; 32];
        for chunk in result.chunks_mut(8) {
            chunk.copy_from_slice(&self.next_u64().to_le_bytes());
        }
        result
    }
}

pub struct TestUserPresence {
    check: Box<dyn Fn() -> UserPresenceResult>,
}

pub struct TestWrite;

impl core::fmt::Write for TestWrite {
    fn write_str(&mut self, _: &str) -> core::fmt::Result {
        Ok(())
    }
}

impl HidConnection for TestEnv {
    fn send_and_maybe_recv(
        &mut self,
        _buf: &mut [u8; 64],
        _timeout: Duration,
    ) -> SendOrRecvResult {
        // TODO: Implement I/O from canned requests/responses for integration testing.
        Ok(SendOrRecvStatus::Sent)
    }
}

impl TestEnv {
    pub fn new() -> Self {
        let rng = TestRng256 { state: 0 };
        let user_presence = TestUserPresence {
            check: Box::new(|| Ok(())),
        };
        let store = MemoryStore::default();
        let upgrade_storage = Some(BufferUpgradeStorage::new().unwrap());
        let customization = DEFAULT_CUSTOMIZATION.into();
        TestEnv {
            rng,
            user_presence,
            store,
            upgrade_storage,
            customization,
            #[cfg(feature = "ca")]
            certificate_authority: None,
        }
    }

    /// Runs the vendor commands of `ctap::ca` on `certificate_authority`.
    #[cfg(feature = "ca")]
    pub fn set_certificate_authority(&mut self, certificate_authority: Box<dyn CertificateAuthority>) {
        self.certificate_authority = Some(certificate_authority);
    }

    pub fn user_presence_mut(&mut self) -> &mut TestUserPresence {
        &mut self.user_presence
    }

    pub fn disable_upgrade_storage(&mut self) {
        self.upgrade_storage = None;
    }

    pub fn customization_mut(&mut self) -> &mut TestCustomization {
        &mut self.customization
    }

    pub fn rng(&mut self) -> &mut TestRng256 {
        &mut self.rng
    }
}

impl TestUserPresence {
    pub fn set(&mut self, check: impl Fn() -> UserPresenceResult + 'static) {
        self.check = Box::new(check);
    }
}

impl UserPresence for TestUserPresence {
    fn check_init(&mut self) {}

    #[cfg(feature = "xous")]
    fn wait_with_timeout(&mut self, _timeout: Duration, _reason: Option<String>, _cid: [u8; 4]) -> UserPresenceResult {
        (self.check)()
    }

    #[cfg(feature = "xous")]
    fn recently_requested(&mut self) -> bool {
        false
    }

    #[cfg(not(feature = "xous"))]
    fn wait_with_timeout(&mut self, _timeout: Duration) -> UserPresenceResult {
        (self.check)()
    }

    #[cfg(feature = "xous")]
    fn poll_approval_ctap1(&mut self, _reason: String, _app_id: [u8; 32]) -> bool {
        (self.check)().is_ok()
    }

    fn check_complete(&mut self) {}
}

impl FirmwareProtection for TestEnv {
    fn lock(&mut self) -> bool {
        true
    }
}

impl key_store::Helper for TestEnv {}

impl AttestationStore for TestEnv {
    fn get(
        &mut self,
        _id: &attestation_store::Id,
    ) -> Result<Option<attestation_store::Attestation>, attestation_store::Error> {
        attestation_store::helper_get(self)
    }

    fn set(
        &mut self,
        _id: &attestation_store::Id,
        attestation: Option<&attestation_store::Attestation>,
    ) -> Result<(), attestation_store::Error> {
        attestation_store::helper_set(self, attestation)
    }

    fn get_ml_dsa(
        &mut self,
        id: &attestation_store::Id,
    ) -> Result<Option<attestation_store::MlDsaAttestation>, attestation_store::Error> {
        attestation_store::ml_dsa_helper_get(self, id)
    }

    fn set_ml_dsa(
        &mut self,
        id: &attestation_store::Id,
        attestation: Option<&attestation_store::MlDsaAttestation>,
    ) -> Result<(), attestation_store::Error> {
        attestation_store::ml_dsa_helper_set(self, id, attestation)
    }
}

impl Env for TestEnv {
    type Rng = TestRng256;
    type UserPresence = TestUserPresence;
    type Store = MemoryStore;
    type KeyStore = Self;
    type AttestationStore = Self;
    type UpgradeStorage = BufferUpgradeStorage;
    type FirmwareProtection = Self;
    type Write = TestWrite;
    type Customization = TestCustomization;
    type HidConnection = Self;

    fn rng(&mut self) -> &mut Self::Rng {
        &mut self.rng
    }

    fn user_presence(&mut self) -> &mut Self::UserPresence {
        &mut self.user_presence
    }

    fn store(&mut self) -> &mut MemoryStore {
        &mut self.store
    }

    fn key_store(&mut self) -> &mut Self {
        self
    }

    fn attestation_store(&mut self) -> &mut Self {
        self
    }

    fn upgrade_storage(&mut self) -> Option<&mut Self::UpgradeStorage> {
        self.upgrade_storage.as_mut()
    }

    fn firmware_protection(&mut self) -> &mut Self::FirmwareProtection {
        self
    }

    fn write(&mut self) -> Self::Write {
        TestWrite
    }

    fn customization(&self) -> &Self::Customization {
        &self.customization
    }

    fn main_hid_connection(&mut self) -> &mut Self::HidConnection {
        self
    }

    #[cfg(feature = "vendor_hid")]
    fn vendor_hid_connection(&mut self) -> &mut Self::HidConnection {
        self
    }

    #[cfg(feature = "ca")]
    fn certificate_authority(&mut self) -> Option<&mut dyn CertificateAuthority> {
        match &mut self.certificate_authority {
            Some(certificate_authority) => Some(&mut **certificate_authority),
            None => None,
        }
    }
}
