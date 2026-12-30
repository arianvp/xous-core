//! How a CA chip delivers a batch attestation key to an authenticator without the host in
//! between learning it, and the keys an authenticator derives from its own secret.
//!
//! The authenticator derives an ML-KEM-768 key (FIPS 203) from its secret. The CA chip
//! encapsulates a key to it, and encrypts the batch seed with AES-256-GCM under a key that
//! HKDF-SHA256 derives from the shared secret, with the batch certificate as associated data.
//! The shared secret is used once, so the nonce is fixed.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use ml_dsa::{MlDsa44, SigningKey};
use ml_kem::{Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem768};
use sha2::Sha256;

use crate::Result;

pub const ENCAPSULATION_KEY_LENGTH: usize = 1184;
pub const CIPHERTEXT_LENGTH: usize = 1088;
pub const WRAPPED_SEED_LENGTH: usize = 32 + 16;

const KEM_INFO: &[u8] = b"fido-attestation device ML-KEM-768 v1";
const ENTERPRISE_INFO: &[u8] = b"fido-attestation device enterprise ML-DSA-44 v1";
const WRAP_INFO: &[u8] = b"fido-attestation batch seed v1";

/// The keys an authenticator derives from its secret.
pub struct DeviceKeys {
    kem_seed: [u8; 64],
    pub enterprise_seed: [u8; 32],
}

impl DeviceKeys {
    pub fn derive(secret: &[u8; 32]) -> Self {
        let hkdf = Hkdf::<Sha256>::new(None, secret);
        let mut keys = DeviceKeys { kem_seed: [0; 64], enterprise_seed: [0; 32] };
        hkdf.expand(KEM_INFO, &mut keys.kem_seed).expect("64 bytes is a valid HKDF length");
        hkdf.expand(ENTERPRISE_INFO, &mut keys.enterprise_seed).expect("32 bytes is a valid HKDF length");
        keys
    }

    fn decapsulation_key(&self) -> DecapsulationKey<MlKem768> {
        DecapsulationKey::from_seed(self.kem_seed.into())
    }

    pub fn encapsulation_key(&self) -> Vec<u8> {
        self.decapsulation_key().encapsulation_key().to_bytes().to_vec()
    }

    pub fn enterprise_public_key(&self) -> Vec<u8> {
        ml_dsa_44_public_key(&self.enterprise_seed)
    }

    /// Decrypts a batch seed that `wrap` encrypted to this authenticator for `certificate`.
    pub fn unwrap(&self, ciphertext: &[u8], wrapped: &[u8], certificate: &[u8]) -> Result<[u8; 32]> {
        let ciphertext = ciphertext.try_into().map_err(|_| "an ML-KEM-768 ciphertext is 1088 bytes")?;
        let shared = self.decapsulation_key().decapsulate(ciphertext);
        let seed = aead(&shared).decrypt(&Nonce::default(), Payload { msg: wrapped, aad: certificate });
        let seed = seed.map_err(|_| "the batch seed does not decrypt")?;
        seed.try_into().map_err(|_| "the batch seed is not 32 bytes".into())
    }
}

impl Drop for DeviceKeys {
    fn drop(&mut self) {
        self.kem_seed.fill(0);
        self.enterprise_seed.fill(0);
    }
}

/// Encrypts `seed`, the key of `certificate`, to the authenticator with `encapsulation_key`.
/// `randomness` must be fresh and secret. Returns the ML-KEM ciphertext and the encrypted seed.
pub fn wrap(
    encapsulation_key: &[u8],
    randomness: &[u8; 32],
    seed: &[u8; 32],
    certificate: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let key = encapsulation_key.try_into().map_err(|_| "an ML-KEM-768 encapsulation key is 1184 bytes")?;
    let key = EncapsulationKey::<MlKem768>::new(key).map_err(|_| "invalid ML-KEM-768 encapsulation key")?;
    let (ciphertext, shared) = key.encapsulate_deterministic(&(*randomness).into());
    let wrapped = aead(&shared)
        .encrypt(&Nonce::default(), Payload { msg: seed, aad: certificate })
        .map_err(|_| "AES-GCM encryption failed")?;
    Ok((ciphertext.to_vec(), wrapped))
}

fn aead(shared: &[u8]) -> Aes256Gcm {
    let mut key = [0; 32];
    Hkdf::<Sha256>::new(None, shared).expand(WRAP_INFO, &mut key).expect("32 bytes is a valid HKDF length");
    Aes256Gcm::new(&key.into())
}

pub fn ml_dsa_44_public_key(seed: &[u8; 32]) -> Vec<u8> {
    let key = SigningKey::<MlDsa44>::from_seed(&(*seed).into());
    let key: &ml_dsa::VerifyingKey<MlDsa44> = key.as_ref();
    key.encode().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivers_a_seed_to_the_device_only() {
        let device = DeviceKeys::derive(&[1; 32]);
        let encapsulation_key = device.encapsulation_key();
        assert_eq!(encapsulation_key.len(), ENCAPSULATION_KEY_LENGTH);
        let (ciphertext, wrapped) = wrap(&encapsulation_key, &[2; 32], &[3; 32], b"certificate").unwrap();
        assert_eq!((ciphertext.len(), wrapped.len()), (CIPHERTEXT_LENGTH, WRAPPED_SEED_LENGTH));
        assert_eq!(device.unwrap(&ciphertext, &wrapped, b"certificate").unwrap(), [3; 32]);

        assert!(device.unwrap(&ciphertext, &wrapped, b"another certificate").is_err());
        assert!(DeviceKeys::derive(&[4; 32]).unwrap(&ciphertext, &wrapped, b"certificate").is_err());
        let mut tampered = wrapped.clone();
        tampered[0] ^= 1;
        assert!(device.unwrap(&ciphertext, &tampered, b"certificate").is_err());
    }

    #[test]
    fn derives_the_same_keys_from_the_same_secret() {
        let (a, b) = (DeviceKeys::derive(&[1; 32]), DeviceKeys::derive(&[1; 32]));
        assert_eq!(a.encapsulation_key(), b.encapsulation_key());
        assert_eq!(a.enterprise_public_key(), b.enterprise_public_key());
        assert_ne!(a.enterprise_public_key(), DeviceKeys::derive(&[2; 32]).enterprise_public_key());
        assert_eq!(a.enterprise_public_key().len(), 1312);
    }
}
