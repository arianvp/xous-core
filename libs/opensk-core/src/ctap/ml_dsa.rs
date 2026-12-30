//! ML-DSA (FIPS 204) for credentials whose private key is kept as the 32-byte seed ξ.
//!
//! The expanded signing key is regenerated from the seed (ML-DSA.KeyGen_internal) for every
//! operation, so only the seed ever needs to be wrapped into a credential ID or stored.

use std::vec::Vec;

use ml_dsa::{MlDsa44, MlDsa65, MlDsaParams, SigningKey};

pub const SEED_LEN: usize = 32;
pub const RND_LEN: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParameterSet {
    MlDsa44,
    MlDsa65,
}

/// Returns the FIPS 204 encoding of the public key derived from `seed`.
pub fn public_key(params: ParameterSet, seed: &[u8; SEED_LEN]) -> Vec<u8> {
    match params {
        ParameterSet::MlDsa44 => public_key_for::<MlDsa44>(seed),
        ParameterSet::MlDsa65 => public_key_for::<MlDsa65>(seed),
    }
}

/// Signs `message` with ML-DSA.Sign (FIPS 204, Algorithm 2) using an empty context string.
///
/// `rnd` is the per-signature randomness of hedged signing and should come from the RNG.
pub fn sign(params: ParameterSet, seed: &[u8; SEED_LEN], message: &[u8], rnd: &[u8; RND_LEN]) -> Vec<u8> {
    match params {
        ParameterSet::MlDsa44 => sign_for::<MlDsa44>(seed, message, rnd),
        ParameterSet::MlDsa65 => sign_for::<MlDsa65>(seed, message, rnd),
    }
}

fn public_key_for<P: MlDsaParams>(seed: &[u8; SEED_LEN]) -> Vec<u8> {
    let key = SigningKey::<P>::from_seed(&(*seed).into());
    key.as_ref().encode().to_vec()
}

fn sign_for<P: MlDsaParams>(seed: &[u8; SEED_LEN], message: &[u8], rnd: &[u8; RND_LEN]) -> Vec<u8> {
    let key = SigningKey::<P>::from_seed(&(*seed).into());
    // ML-DSA.Sign calls ML-DSA.Sign_internal on M' = 0 || |ctx| || ctx || M, where the leading 0
    // selects pure (not pre-hashed) ML-DSA. With an empty context that prefix is [0, 0].
    key.expanded_key().sign_internal(&[&[0, 0], message], &(*rnd).into()).encode().to_vec()
}

#[cfg(test)]
mod test {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, Signature, VerifyingKey};

    use super::*;

    fn verify<P: MlDsaParams>(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let public_key = EncodedVerifyingKey::<P>::try_from(public_key).unwrap();
        let signature = EncodedSignature::<P>::try_from(signature).unwrap();
        let signature = Signature::<P>::decode(&signature).unwrap();
        VerifyingKey::<P>::decode(&public_key).verify_with_context(message, &[], &signature)
    }

    fn check<P: MlDsaParams>(params: ParameterSet, public_key_len: usize, signature_len: usize) {
        let seed = [0x5A; SEED_LEN];
        let message = b"authenticator data || client data hash";
        let public_key = public_key(params, &seed);
        assert_eq!(public_key.len(), public_key_len);
        assert_eq!(public_key, super::public_key(params, &seed));

        let signature = sign(params, &seed, message, &[0x11; RND_LEN]);
        assert_eq!(signature.len(), signature_len);
        assert!(verify::<P>(&public_key, message, &signature));
        assert!(!verify::<P>(&public_key, b"another message", &signature));

        let other = sign(params, &seed, message, &[0x22; RND_LEN]);
        assert_ne!(signature, other);
        assert!(verify::<P>(&public_key, message, &other));

        let other_key = super::public_key(params, &[0xA5; SEED_LEN]);
        assert!(!verify::<P>(&other_key, message, &signature));

        // With all-zero randomness, hedged signing is the deterministic variant of ML-DSA.Sign.
        let deterministic =
            SigningKey::<P>::from_seed(&seed.into()).expanded_key().sign_deterministic(message, &[]).unwrap();
        assert_eq!(sign(params, &seed, message, &[0; RND_LEN]), deterministic.encode().to_vec());
    }

    #[test]
    fn test_ml_dsa_44_sign_verify() {
        check::<MlDsa44>(ParameterSet::MlDsa44, 1312, 2420);
    }

    #[test]
    fn test_ml_dsa_65_sign_verify() {
        check::<MlDsa65>(ParameterSet::MlDsa65, 1952, 3309);
    }
}
