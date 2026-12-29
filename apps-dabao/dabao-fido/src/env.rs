use std::time::{Duration, Instant};

use bao1x_api::dabao::APP_FIDO_INDICES;
use ctap_crypto::rng256::XousRng256;
use keystore::Keystore;
use opensk_core::KEEPALIVE_DELAY;
use opensk_core::api::attestation_store::{self, AttestationStore};
use opensk_core::api::connection::{HidConnection, SendOrRecvError, SendOrRecvResult, SendOrRecvStatus};
use opensk_core::api::customization::{CustomizationImpl, DEFAULT_CUSTOMIZATION};
use opensk_core::api::firmware_protection::FirmwareProtection;
use opensk_core::api::key_store;
use opensk_core::api::kv_store::{StoreError, StoreResult};
use opensk_core::api::upgrade_storage::{StorageResult, UpgradeStorage};
use opensk_core::api::user_presence::{UserPresence, UserPresenceError, UserPresenceResult};
use opensk_core::ctap::U2F_UP_PROMPT_TIMEOUT;
use opensk_core::ctap::data_formats::EnterpriseAttestationMode;
use opensk_core::ctap::hid::{CtapHid, KeepaliveStatus};
use opensk_core::env::Env;
use usb_bao1x::RawFidoReport;

use fido_attestation::authority::{CertificateAuthority, State};

use crate::ca::CaPlatform;

/// The SHA-256 of the trees of the attestation CA.
#[cfg(feature = "bao1x")]
type CaHash = crate::hash::Sha256;
#[cfg(not(feature = "bao1x"))]
type CaHash = sha2::Sha256;
use crate::slot_store::{SLOT_LEN, SlotBackend, SlotStore};
use crate::touch::TouchSensor;

const CUSTOMIZATION: CustomizationImpl = CustomizationImpl {
    // The counter would be rewritten on every assertion. A counter that stays 0 tells relying
    // parties that the authenticator does not keep one.
    use_signature_counter: false,
    // Falls back to self-attestation until a batch attestation is provisioned.
    use_batch_attestation: true,
    max_supported_resident_keys: 50,
    max_large_blob_array_size: 1024,
    ..DEFAULT_CUSTOMIZATION
};

/// The relying party IDs that may ask for enterprise attestation, separated by commas. Enterprise
/// attestation is off without any.
const ENTERPRISE_RP_IDS: Option<&str> = option_env!("DABAO_FIDO_ENTERPRISE_RP_IDS");

fn customization() -> CustomizationImpl {
    let rp_ids: Vec<&'static str> = ENTERPRISE_RP_IDS
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|rp_id| !rp_id.is_empty())
        .collect();
    CustomizationImpl {
        enterprise_attestation_mode: (!rp_ids.is_empty())
            .then_some(EnterpriseAttestationMode::VendorFacilitated),
        enterprise_rp_id_list: rp_ids.leak(),
        ..CUSTOMIZATION
    }
}

/// The keystore's application slots reserved for dabao-fido, sealed with the keystore's AES-KWP.
pub struct KeystoreSlots {
    keystore: Keystore,
}

impl SlotBackend for KeystoreSlots {
    fn slot_count(&self) -> usize {
        APP_FIDO_INDICES.len()
    }

    fn read(&self, index: usize) -> StoreResult<[u8; SLOT_LEN]> {
        self.keystore.read_app_key(APP_FIDO_INDICES.start + index).map_err(|e| {
            log::error!("couldn't read app slot {}: {:?}", index, e);
            StoreError::StorageError
        })
    }

    fn write(&mut self, index: usize, data: &[u8; SLOT_LEN]) -> StoreResult<()> {
        self.keystore.write_app_key(APP_FIDO_INDICES.start + index, data).map_err(|e| {
            log::error!("couldn't write app slot {}: {:?}", index, e);
            StoreError::StorageError
        })
    }

    fn seal(&self, plaintext: &[u8]) -> StoreResult<Vec<u8>> {
        self.keystore.wrap_key(plaintext).map_err(|e| {
            log::error!("couldn't wrap a record: {:?}", e);
            StoreError::StorageError
        })
    }

    fn open(&self, sealed: &[u8], plaintext_len: usize) -> StoreResult<Vec<u8>> {
        self.keystore.unwrap_key(sealed, plaintext_len).map_err(|e| {
            log::warn!("couldn't unwrap a record: {:?}", e);
            StoreError::InvalidStorage
        })
    }
}

pub struct DabaoHidConnection {
    pub endpoint: usb_bao1x::UsbHid,
}

impl HidConnection for DabaoHidConnection {
    fn send_and_maybe_recv(&mut self, buf: &mut [u8; 64], _timeout: Duration) -> SendOrRecvResult {
        let mut report = RawFidoReport::default();
        report.packet.copy_from_slice(buf);
        self.endpoint.u2f_send(report).map(|()| SendOrRecvStatus::Sent).map_err(|e| {
            log::error!("couldn't send a FIDO packet: {:?}", e);
            SendOrRecvError
        })
    }
}

/// A U2F request that is waiting for a touch.
struct PendingCtap1 {
    app_id: [u8; 32],
    since: Instant,
    last_poll: Instant,
}

pub struct DabaoEnv {
    rng: XousRng256,
    store: SlotStore<KeystoreSlots>,
    connection: DabaoHidConnection,
    touch: TouchSensor,
    pending_ctap1: Option<PendingCtap1>,
    customization: CustomizationImpl,
    ca: State<CaPlatform, CaHash>,
}

impl DabaoEnv {
    pub fn new() -> Self {
        let xns = xous_names::XousNames::new().unwrap();
        let slots = KeystoreSlots { keystore: Keystore::new_key(&xns, "dabao-fido") };
        let store = SlotStore::load(slots).expect("couldn't load the credential store");
        let ca = State::load(CaPlatform::new(&xns)).unwrap_or_else(|e| {
            log::error!("couldn't load the attestation CA: {e}");
            State::Broken
        });
        if ca.is_configured() {
            log::info!("this key is an attestation CA");
        }
        log::info!(
            "credential store loaded, {} of {} slots free",
            store.free_slots(),
            APP_FIDO_INDICES.len()
        );
        DabaoEnv {
            rng: XousRng256::new(&xns),
            store,
            connection: DabaoHidConnection { endpoint: usb_bao1x::UsbHid::new() },
            touch: TouchSensor::start(),
            pending_ctap1: None,
            customization: customization(),
            ca,
        }
    }

    pub fn connection(&mut self) -> &mut DabaoHidConnection {
        &mut self.connection
    }

    /// Tells the host that we are waiting for the user. Cancel requests are not read, so a
    /// cancelled request runs until its timeout.
    fn send_keepalive_up_needed(&mut self, cid: [u8; 4]) {
        for mut packet in CtapHid::keepalive(cid, KeepaliveStatus::UpNeeded) {
            self.connection.send_and_maybe_recv(&mut packet, KEEPALIVE_DELAY).ok();
        }
    }
}

impl UserPresence for DabaoEnv {
    fn check_init(&mut self) {}

    fn wait_with_timeout(
        &mut self,
        timeout: Duration,
        reason: Option<String>,
        cid: [u8; 4],
    ) -> UserPresenceResult {
        log::info!("touch to approve: {}", reason.as_deref().unwrap_or("").replace('\n', " "));
        let start = Instant::now();
        loop {
            if self.touch.take_touch_since(start) {
                log::info!("approved");
                return Ok(());
            }
            if start.elapsed() >= timeout {
                log::info!("not approved in time");
                return Err(UserPresenceError::Timeout);
            }
            self.send_keepalive_up_needed(cid);
            std::thread::sleep(KEEPALIVE_DELAY);
        }
    }

    fn recently_requested(&mut self) -> bool {
        self.pending_ctap1.as_ref().is_some_and(|pending| pending.last_poll.elapsed() < U2F_UP_PROMPT_TIMEOUT)
    }

    /// U2F hosts repeat a request until it is approved. A touch approves it if it came after the
    /// request was first seen.
    fn poll_approval_ctap1(&mut self, reason: String, app_id: [u8; 32]) -> bool {
        let now = Instant::now();
        let is_new = !self.pending_ctap1.as_ref().is_some_and(|pending| {
            pending.app_id == app_id && now.duration_since(pending.last_poll) < U2F_UP_PROMPT_TIMEOUT
        });
        if is_new {
            log::info!("touch to approve: {}", reason);
            self.pending_ctap1 = Some(PendingCtap1 { app_id, since: now, last_poll: now });
        }
        let pending = self.pending_ctap1.as_mut().unwrap();
        pending.last_poll = now;
        if self.touch.take_touch_since(pending.since) {
            log::info!("approved");
            self.pending_ctap1 = None;
            true
        } else {
            false
        }
    }

    fn check_complete(&mut self) {}
}

impl FirmwareProtection for DabaoEnv {
    fn lock(&mut self) -> bool {
        false
    }
}

impl key_store::Helper for DabaoEnv {}

impl AttestationStore for DabaoEnv {
    fn get(
        &mut self,
        id: &attestation_store::Id,
    ) -> Result<Option<attestation_store::Attestation>, attestation_store::Error> {
        match id {
            attestation_store::Id::Batch => attestation_store::helper_get(self),
            // Enterprise attestation is ML-DSA only.
            attestation_store::Id::Enterprise => Ok(None),
        }
    }

    fn set(
        &mut self,
        id: &attestation_store::Id,
        attestation: Option<&attestation_store::Attestation>,
    ) -> Result<(), attestation_store::Error> {
        if !matches!(id, attestation_store::Id::Batch) {
            return Err(attestation_store::Error::NoSupport);
        }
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

/// Firmware upgrades over CTAP are not supported; the type cannot be constructed.
pub enum NoUpgradeStorage {}

impl UpgradeStorage for NoUpgradeStorage {
    fn write_bundle(&mut self, _offset: usize, _data: Vec<u8>) -> StorageResult<()> {
        match *self {}
    }

    fn bundle_identifier(&self) -> u32 {
        match *self {}
    }

    fn running_firmware_version(&self) -> u64 {
        match *self {}
    }
}

pub struct Console;

impl core::fmt::Write for Console {
    fn write_str(&mut self, string: &str) -> core::fmt::Result {
        log::info!("{}", string);
        Ok(())
    }
}

impl Env for DabaoEnv {
    type AttestationStore = Self;
    type Customization = CustomizationImpl;
    type FirmwareProtection = Self;
    type HidConnection = DabaoHidConnection;
    type KeyStore = Self;
    type Rng = XousRng256;
    type Store = SlotStore<KeystoreSlots>;
    type UpgradeStorage = NoUpgradeStorage;
    type UserPresence = Self;
    type Write = Console;

    fn rng(&mut self) -> &mut Self::Rng {
        &mut self.rng
    }

    fn user_presence(&mut self) -> &mut Self::UserPresence {
        self
    }

    fn store(&mut self) -> &mut Self::Store {
        &mut self.store
    }

    fn key_store(&mut self) -> &mut Self {
        self
    }

    fn attestation_store(&mut self) -> &mut Self {
        self
    }

    fn upgrade_storage(&mut self) -> Option<&mut Self::UpgradeStorage> {
        None
    }

    fn firmware_protection(&mut self) -> &mut Self::FirmwareProtection {
        self
    }

    fn write(&mut self) -> Self::Write {
        Console
    }

    fn customization(&self) -> &Self::Customization {
        &self.customization
    }

    fn main_hid_connection(&mut self) -> &mut Self::HidConnection {
        &mut self.connection
    }

    fn certificate_authority(&mut self) -> Option<&mut dyn CertificateAuthority> {
        #[cfg(feature = "bao1x")]
        crate::hash::report();
        Some(&mut self.ca)
    }

    fn certificate_authority_report(&mut self) -> Option<String> {
        #[cfg(feature = "bao1x")]
        return Some(crate::hash::report().to_owned());
        #[cfg(not(feature = "bao1x"))]
        None
    }
}
