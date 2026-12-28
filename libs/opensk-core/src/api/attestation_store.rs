use std::vec::Vec;
use crate::api::kv_store::{KeyValueStore, StoreError, StoreUpdate};

use crate::env::Env;

/// Identifies an attestation.
#[derive(Clone, PartialEq, Eq)]
pub enum Id {
    Batch,
    Enterprise,
}

#[cfg_attr(feature = "std", derive(Debug, PartialEq, Eq))]
pub struct Attestation {
    /// ECDSA private key (big-endian).
    pub private_key: [u8; 32],
    pub certificate: Vec<u8>,
}

/// An ML-DSA-44 attestation.
#[cfg_attr(feature = "std", derive(Debug, PartialEq, Eq))]
pub struct MlDsaAttestation {
    /// The ML-DSA-44 key generation seed ξ (FIPS 204).
    pub seed: [u8; 32],
    pub certificate: Vec<u8>,
}

/// Stores enterprise or batch attestations.
pub trait AttestationStore {
    /// Returns an attestation given its id, if it exists.
    ///
    /// This should always return the attestation. Checking whether it is ok to use the attestation
    /// is done in the CTAP library.
    fn get(&mut self, id: &Id) -> Result<Option<Attestation>, Error>;

    /// Sets the attestation for a given id.
    ///
    /// This function may not be supported.
    fn set(&mut self, id: &Id, attestation: Option<&Attestation>) -> Result<(), Error>;

    /// Returns the ML-DSA-44 attestation of a given id, if it exists.
    ///
    /// The CTAP library prefers it to the ECDSA attestation of `get` for CTAP2. U2F only uses
    /// `get`.
    fn get_ml_dsa(&mut self, _id: &Id) -> Result<Option<MlDsaAttestation>, Error> {
        Ok(None)
    }

    /// Sets the ML-DSA-44 attestation for a given id.
    ///
    /// This function may not be supported.
    fn set_ml_dsa(&mut self, _id: &Id, _attestation: Option<&MlDsaAttestation>) -> Result<(), Error> {
        Err(Error::NoSupport)
    }
}

/// Attestation store errors.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    Storage,
    Internal,
    NoSupport,
}

/// Keys of the environment store reserved for the attestation store.
pub const STORAGE_KEYS: &[usize] = &[1, 2];

pub fn helper_get(env: &mut impl Env) -> Result<Option<Attestation>, Error> {
    let private_key = env.store().find(PRIVATE_KEY_STORAGE_KEY)?;
    let certificate = env.store().find(CERTIFICATE_STORAGE_KEY)?;
    let (private_key, certificate) = match (private_key, certificate) {
        (Some(x), Some(y)) => (x, y),
        (None, None) => return Ok(None),
        _ => return Err(Error::Internal),
    };
    if private_key.len() != 32 {
        return Err(Error::Internal);
    }
    Ok(Some(Attestation {
        private_key: *array_ref![private_key, 0, 32],
        certificate,
    }))
}

pub fn helper_set(env: &mut impl Env, attestation: Option<&Attestation>) -> Result<(), Error> {
    let updates = match attestation {
        None => [
            StoreUpdate::Remove {
                key: PRIVATE_KEY_STORAGE_KEY,
            },
            StoreUpdate::Remove {
                key: CERTIFICATE_STORAGE_KEY,
            },
        ],
        Some(attestation) => [
            StoreUpdate::Insert {
                key: PRIVATE_KEY_STORAGE_KEY,
                value: &attestation.private_key[..],
            },
            StoreUpdate::Insert {
                key: CERTIFICATE_STORAGE_KEY,
                value: &attestation.certificate[..],
            },
        ],
    };
    Ok(env.store().transaction(&updates)?)
}

const PRIVATE_KEY_STORAGE_KEY: usize = STORAGE_KEYS[0];
const CERTIFICATE_STORAGE_KEY: usize = STORAGE_KEYS[1];

/// Keys of the environment store reserved for the ML-DSA attestations of the attestation store.
pub const ML_DSA_STORAGE_KEYS: core::ops::Range<usize> = 4..16;

/// Number of store values a certificate may span, as certificates exceed the maximum value length.
const ML_DSA_CERTIFICATE_CHUNKS: usize = 5;

/// The seed key, followed by the certificate chunk keys, of the ML-DSA attestation `id`.
fn ml_dsa_storage_keys(id: &Id) -> core::ops::Range<usize> {
    let len = 1 + ML_DSA_CERTIFICATE_CHUNKS;
    let start = ML_DSA_STORAGE_KEYS.start
        + match id {
            Id::Batch => 0,
            Id::Enterprise => len,
        };
    start..start + len
}

pub fn ml_dsa_helper_get(env: &mut impl Env, id: &Id) -> Result<Option<MlDsaAttestation>, Error> {
    let mut keys = ml_dsa_storage_keys(id);
    let seed = match env.store().find(keys.next().unwrap())? {
        None => return Ok(None),
        Some(seed) if seed.len() == 32 => *array_ref![seed, 0, 32],
        Some(_) => return Err(Error::Internal),
    };
    let mut certificate = Vec::new();
    for key in keys {
        match env.store().find(key)? {
            Some(chunk) => certificate.extend_from_slice(&chunk),
            None => break,
        }
    }
    if certificate.is_empty() {
        return Err(Error::Internal);
    }
    Ok(Some(MlDsaAttestation { seed, certificate }))
}

pub fn ml_dsa_helper_set(
    env: &mut impl Env,
    id: &Id,
    attestation: Option<&MlDsaAttestation>,
) -> Result<(), Error> {
    let mut keys = ml_dsa_storage_keys(id);
    let seed_key = keys.next().unwrap();
    let mut updates = Vec::new();
    match attestation {
        None => {
            updates.push(StoreUpdate::Remove { key: seed_key });
            updates.extend(keys.map(|key| StoreUpdate::Remove { key }));
        }
        Some(attestation) => {
            let chunk_len = env.store().max_value_length();
            let chunks: Vec<&[u8]> = attestation.certificate.chunks(chunk_len).collect();
            if chunks.is_empty() || chunks.len() > ML_DSA_CERTIFICATE_CHUNKS {
                return Err(Error::Internal);
            }
            updates.push(StoreUpdate::Insert { key: seed_key, value: &attestation.seed[..] });
            for (key, chunk) in keys.clone().zip(chunks.iter()) {
                updates.push(StoreUpdate::Insert { key, value: *chunk });
            }
            updates.extend(keys.skip(chunks.len()).map(|key| StoreUpdate::Remove { key }));
        }
    }
    Ok(env.store().transaction(&updates)?)
}

impl From<StoreError> for Error {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::InvalidArgument
            | StoreError::NoCapacity
            | StoreError::NoLifetime
            | StoreError::InvalidStorage => Error::Internal,
            StoreError::StorageError => Error::Storage,
        }
    }
}
