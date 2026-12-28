//! An offline ML-DSA-87 root (RFC 9881) that certifies the LMS trees of CA chips as intermediate
//! CAs. It is stateless: its key is a seed.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use ml_dsa::{MlDsa87, SigningKey};

use fido_attestation::cert::{self, Certificate, Name, Profile, Request};
use fido_attestation::Result;

pub const KEY_FILE: &str = "root.seed";
pub const CERTIFICATE_FILE: &str = "root.der";

pub struct Root {
    key: SigningKey<MlDsa87>,
    pub certificate: Vec<u8>,
}

impl Root {
    pub fn create(dir: &Path, name: &Name) -> Result<Self> {
        fs::create_dir_all(dir)?;
        if dir.join(KEY_FILE).exists() || dir.join(CERTIFICATE_FILE).exists() {
            return Err(format!("{} already holds a root", dir.display()).into());
        }
        let mut seed = [0; 32];
        getrandom::fill(&mut seed)?;
        let key = SigningKey::<MlDsa87>::from_seed(&seed.into());
        let public_key = public_key(&key);
        let request = Request {
            serial: &crate::random_serial()?,
            issuer: &name.to_der(),
            subject: &name.to_der(),
            subject_public_key_info: &cert::subject_public_key_info(cert::OID_ML_DSA_87, &public_key),
            not_before: crate::now(),
            profile: Profile::Root { key_identifier: cert::key_identifier(&public_key) },
        };
        let mut root = Root { key, certificate: Vec::new() };
        let tbs = cert::tbs_certificate(&request, cert::OID_ML_DSA_87);
        root.certificate = cert::certificate(&tbs, cert::OID_ML_DSA_87, &root.sign(&tbs)?);
        write_new(&dir.join(KEY_FILE), &seed, 0o600)?;
        write_new(&dir.join(CERTIFICATE_FILE), &root.certificate, 0o644)?;
        Ok(root)
    }

    pub fn open(dir: &Path) -> Result<Self> {
        let seed: [u8; 32] = fs::read(dir.join(KEY_FILE))?
            .try_into()
            .map_err(|_| format!("{} is not 32 bytes", dir.join(KEY_FILE).display()))?;
        let key = SigningKey::<MlDsa87>::from_seed(&seed.into());
        let certificate = fs::read(dir.join(CERTIFICATE_FILE))?;
        if Certificate::parse(&certificate)?.public_key != &public_key(&key)[..] {
            return Err(format!("{} is not the certificate of the root key", CERTIFICATE_FILE).into());
        }
        Ok(Root { key, certificate })
    }

    /// Certifies the LMS tree with the HSS public key `public_key` and the DER Name `subject`.
    pub fn certify(&self, subject: &[u8], public_key: &[u8]) -> Result<Vec<u8>> {
        let root = Certificate::parse(&self.certificate)?;
        let request = Request {
            serial: &crate::random_serial()?,
            issuer: root.subject,
            subject,
            subject_public_key_info: &cert::subject_public_key_info(cert::OID_HSS_LMS, public_key),
            not_before: crate::now(),
            profile: Profile::Intermediate {
                key_identifier: cert::key_identifier(public_key),
                authority_key_identifier: root.key_identifier(),
            },
        };
        let tbs = cert::tbs_certificate(&request, cert::OID_ML_DSA_87);
        Ok(cert::certificate(&tbs, cert::OID_ML_DSA_87, &self.sign(&tbs)?))
    }

    /// Signs `message` with an empty context, hedged with fresh randomness (FIPS 204, 5.2).
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let mut randomness = [0; 32];
        getrandom::fill(&mut randomness)?;
        let signature = self.key.expanded_key().sign_internal(&[&[0, 0], message], &randomness.into());
        Ok(signature.encode().to_vec())
    }
}

fn public_key(key: &SigningKey<MlDsa87>) -> Vec<u8> {
    let key: &ml_dsa::VerifyingKey<MlDsa87> = key.as_ref();
    key.encode().to_vec()
}

fn write_new(path: &Path, contents: &[u8], mode: u32) -> Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).mode(mode).open(path)?;
    file.write_all(contents)?;
    file.sync_all()?;
    Ok(())
}
