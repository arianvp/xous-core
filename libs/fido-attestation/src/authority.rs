//! An attestation CA that runs on a chip: LMS trees of height 10 whose leaf index is a one-way
//! counter, and that build the certificates they sign themselves.
//!
//! Each tree is an intermediate CA, certified by the root as `Profile::Intermediate`. A
//! certificate request names only the attestation public key, the AAGUID and the start of
//! validity; the subject, the issuer, the serial number and the extensions come from the
//! configuration and the chip.
//!
//! A leaf is used for one signature only: its counter is incremented and read back before
//! signing, so a reset at any point can skip a leaf but never reuse one. Every signature is
//! verified against the tree's stored public key before the certificate leaves the chip.


use crate::cert::{self, Certificate, Name, Profile, Request, Time};
use crate::delivery;
use crate::der;
use crate::lms::{self, Height, LmsHash, SigningKey};
use crate::Result;

pub const HEIGHT: Height = Height::H10;
pub const MAX_TREES: usize = 32;
pub const SLOT_LENGTH: usize = 32;
const CONFIG_SLOTS: usize = 48;
/// The sealed identifier and seed of a tree, and its root hash.
const SLOTS_PER_TREE: usize = 3;
/// The sealed seed of the batch attestation key.
const BATCH_SLOT: usize = CONFIG_SLOTS + MAX_TREES * SLOTS_PER_TREE;
const BATCH_SLOTS: usize = 2;
pub const SLOTS: usize = BATCH_SLOT + BATCH_SLOTS;
pub const ML_DSA_44_PUBLIC_KEY_LENGTH: usize = 1312;
const SECRET_LENGTH: usize = 16 + 32;
/// Marks data that `write_blob` wrote, since slots that were never written hold anything.
const BLOB_MAGIC: [u8; 4] = *b"LMCA";

/// What the CA needs from its chip.
pub trait Platform {
    /// Reads slot `index` of `SLOTS`.
    fn read_slot(&mut self, index: usize) -> Result<[u8; SLOT_LENGTH]>;
    fn write_slot(&mut self, index: usize, data: &[u8; SLOT_LENGTH]) -> Result<()>;
    /// Encrypts and authenticates `data` with a key that never leaves the chip.
    fn seal(&mut self, data: &[u8]) -> Result<Vec<u8>>;
    fn open(&mut self, sealed: &[u8], length: usize) -> Result<Vec<u8>>;
    /// The one-way counter of tree `tree`.
    fn counter(&mut self, tree: usize) -> Result<u32>;
    fn increment_counter(&mut self, tree: usize) -> Result<()>;
    fn fill_random(&mut self, buffer: &mut [u8]) -> Result<()>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub country: String,
    pub organization: String,
    /// The common name of the trees is this, the CA's identifier and the tree's number.
    pub ca_common_name: String,
    pub attestation_common_name: String,
    /// Where the certificates of the trees are published, for authority information access.
    pub ca_issuers: Option<String>,
    pub aaguids: Vec<[u8; 16]>,
    pub trees: usize,
}

/// The configuration and what the chip chose when it was configured.
struct Stored {
    config: Config,
    identifier: [u8; 4],
}

impl Stored {
    fn to_der(&self) -> Vec<u8> {
        let config = &self.config;
        let aaguids: Vec<Vec<u8>> = config.aaguids.iter().map(|aaguid| der::octet_string(aaguid)).collect();
        let aaguids: Vec<&[u8]> = aaguids.iter().map(Vec::as_slice).collect();
        let mut fields = vec![
            der::octet_string(&self.identifier),
            der::printable_string(&config.country),
            der::utf8_string(&config.organization),
            der::utf8_string(&config.ca_common_name),
            der::utf8_string(&config.attestation_common_name),
            der::seq(&aaguids),
            der::unsigned_integer(&[config.trees as u8]),
        ];
        if let Some(url) = &config.ca_issuers {
            fields.push(der::tlv(0x80, url.as_bytes()));
        }
        let fields: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
        der::seq(&fields)
    }

    fn from_der(encoded: &[u8]) -> Result<Self> {
        let fields = der::parse_all(der::expect(encoded, 0x30)?.content)?;
        let text = |index: usize| -> Result<String> {
            let field = fields.get(index).ok_or("the CA configuration is short")?;
            Ok(std::str::from_utf8(field.content)?.to_owned())
        };
        let identifier = fields.first().ok_or("the CA configuration is empty")?.content.try_into()?;
        let aaguids = der::parse_all(fields.get(5).ok_or("the CA configuration is short")?.content)?
            .iter()
            .map(|aaguid| aaguid.content.try_into())
            .collect::<std::result::Result<_, _>>()?;
        let trees = match fields.get(6).map(|field| field.content) {
            Some([trees]) => *trees as usize,
            _ => return Err("bad tree count in the CA configuration".into()),
        };
        let ca_issuers = match fields.get(7) {
            Some(field) if field.tag == 0x80 => Some(std::str::from_utf8(field.content)?.to_owned()),
            _ => None,
        };
        let config = Config {
            country: text(1)?,
            organization: text(2)?,
            ca_common_name: text(3)?,
            attestation_common_name: text(4)?,
            ca_issuers,
            aaguids,
            trees,
        };
        Ok(Stored { config, identifier })
    }
}

/// A tree as the root needs it to certify it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tree {
    pub index: usize,
    /// The DER Name that the tree's certificate must have as its subject.
    pub subject: Vec<u8>,
    /// The tree's HSS public key.
    pub public_key: Vec<u8>,
    pub next_leaf: u32,
}

/// An issued certificate, and the leaf that signed it.
pub struct Issued {
    pub certificate: Vec<u8>,
    pub tree: usize,
    pub leaf: u32,
}

pub struct Authority<P, D> {
    platform: P,
    stored: Stored,
    /// The tree that signs, and its key, which takes about 9 million hashes to compute.
    active: Option<(usize, SigningKey<D>)>,
}

impl<P: Platform, D: LmsHash> Authority<P, D> {
    /// Loads the CA, or returns the platform if it was never configured.
    pub fn load(mut platform: P) -> Result<std::result::Result<Self, P>> {
        let encoded = read_blob(&mut platform, 0, CONFIG_SLOTS)?;
        if encoded.is_empty() {
            return Ok(Err(platform));
        }
        let stored = Stored::from_der(&encoded)?;
        Ok(Ok(Authority { platform, stored, active: None }))
    }

    /// Configures a CA that was never configured, and generates its trees. This takes about 9
    /// million hashes per tree.
    pub fn configure(mut platform: P, config: Config) -> Result<Self> {
        if !read_blob(&mut platform, 0, CONFIG_SLOTS)?.is_empty() {
            return Err("this CA is already configured".into());
        }
        if config.trees == 0 || config.trees > MAX_TREES {
            return Err(format!("a CA has 1 to {MAX_TREES} trees").into());
        }
        if config.aaguids.is_empty() {
            return Err("a CA needs at least one AAGUID".into());
        }
        let mut identifier = [0; 4];
        platform.fill_random(&mut identifier)?;
        let stored = Stored { config, identifier };
        let mut authority = Authority { platform, stored, active: None };
        for tree in 0..authority.stored.config.trees {
            let mut secret = [0; SECRET_LENGTH];
            authority.platform.fill_random(&mut secret)?;
            let sealed = authority.platform.seal(&secret)?;
            write_blob(&mut authority.platform, tree_slot(tree), 2, &sealed)?;
            let key = authority.key(tree)?;
            let root = key.public_key()[24..].try_into().expect("an LMS root is 32 bytes");
            authority.platform.write_slot(tree_slot(tree) + 2, &root)?;
            authority.active = Some((tree, key));
        }
        // The configuration goes last: until it is written, nothing was signed, and configuring
        // again replaces the trees.
        let encoded = authority.stored.to_der();
        write_blob(&mut authority.platform, 0, CONFIG_SLOTS, &encoded)?;
        Ok(authority)
    }

    pub fn config(&self) -> &Config {
        &self.stored.config
    }

    pub fn trees(&mut self) -> Result<Vec<Tree>> {
        (0..self.stored.config.trees)
            .map(|index| {
                Ok(Tree {
                    index,
                    subject: self.tree_name(index).to_der(),
                    public_key: cert::hss_public_key(&self.lms_public_key(index)?),
                    next_leaf: self.platform.counter(index)?,
                })
            })
            .collect()
    }

    /// Certifies the ML-DSA-44 attestation key `public_key` of authenticators with `aaguid`.
    pub fn issue(&mut self, public_key: &[u8], aaguid: [u8; 16], not_before: Time) -> Result<Issued> {
        if public_key.len() != ML_DSA_44_PUBLIC_KEY_LENGTH {
            return Err("an ML-DSA-44 public key is 1312 bytes".into());
        }
        if !self.stored.config.aaguids.contains(&aaguid) {
            return Err("this CA does not certify that AAGUID".into());
        }
        let tree = self.next_tree()?;
        let lms_public_key = self.lms_public_key(tree)?;
        let hss_public_key = cert::hss_public_key(&lms_public_key);
        let mut serial = [0; 16];
        self.platform.fill_random(&mut serial)?;
        let request = Request {
            serial: &cert::serial_from_random(serial),
            issuer: &self.tree_name(tree).to_der(),
            subject: &self.attestation_name().to_der(),
            subject_public_key_info: &cert::subject_public_key_info(cert::OID_ML_DSA_44, public_key),
            not_before,
            profile: Profile::Attestation {
                aaguid,
                authority_key_identifier: cert::key_identifier(&hss_public_key),
                ca_issuers: self.stored.config.ca_issuers.clone(),
            },
        };
        let tbs = cert::tbs_certificate(&request, cert::OID_HSS_LMS);

        if !matches!(self.active, Some((active, _)) if active == tree) {
            let key = self.key(tree)?;
            if key.public_key() != lms_public_key {
                return Err(format!("tree {tree} does not match its stored root").into());
            }
            self.active = Some((tree, key));
        }
        let leaf = self.platform.counter(tree)?;
        if leaf >= HEIGHT.leaves() {
            return Err(format!("tree {tree} has no leaves left").into());
        }
        self.platform.increment_counter(tree)?;
        if self.platform.counter(tree)? != leaf + 1 {
            return Err(format!("the counter of tree {tree} did not advance by one").into());
        }
        let mut randomizer = [0; 32];
        self.platform.fill_random(&mut randomizer)?;
        let (_, key) = self.active.as_ref().expect("the active key was set");
        let signature = key.sign(leaf, &randomizer, &tbs)?;
        lms::verify::<D>(&lms_public_key, &tbs, &signature)
            .map_err(|e| format!("the signature of leaf {leaf} of tree {tree} failed to verify: {e}"))?;
        Ok(Issued { certificate: cert::certificate(&tbs, cert::OID_HSS_LMS, &cert::hss_signature(&signature)), tree, leaf })
    }

    /// Generates a batch attestation key, which replaces the one before, and certifies it.
    pub fn new_batch(&mut self, aaguid: [u8; 16], not_before: Time) -> Result<Issued> {
        let mut seed = [0; 32];
        self.platform.fill_random(&mut seed)?;
        let sealed = self.platform.seal(&seed)?;
        write_blob(&mut self.platform, BATCH_SLOT, BATCH_SLOTS, &sealed)?;
        let issued = self.issue(&delivery::ml_dsa_44_public_key(&seed), aaguid, not_before);
        seed.fill(0);
        issued
    }

    /// Encrypts the batch seed to the authenticator with `encapsulation_key`. `certificate` must be
    /// the batch key's, signed by one of the trees. Returns the ML-KEM ciphertext and the
    /// encrypted seed.
    pub fn deliver(&mut self, encapsulation_key: &[u8], certificate: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let sealed = read_blob(&mut self.platform, BATCH_SLOT, BATCH_SLOTS)?;
        if sealed.is_empty() {
            return Err("this CA has no batch key".into());
        }
        let mut seed: [u8; 32] = self.platform.open(&sealed, 32)?[..].try_into()?;
        let parsed = Certificate::parse(certificate)?;
        if parsed.public_key != delivery::ml_dsa_44_public_key(&seed) {
            seed.fill(0);
            return Err("that is not the certificate of the batch key".into());
        }
        let mut signed = false;
        for tree in 0..self.stored.config.trees {
            let lms_public_key = self.lms_public_key(tree)?;
            if parsed.authority_key_identifier == Some(&cert::key_identifier(&cert::hss_public_key(&lms_public_key))[..]) {
                let signature = parsed.signature.strip_prefix(&0u32.to_be_bytes()).unwrap_or_default();
                signed = lms::verify::<D>(&lms_public_key, parsed.tbs_certificate, signature).is_ok();
                break;
            }
        }
        if !signed {
            seed.fill(0);
            return Err("the batch certificate was not signed by this CA".into());
        }
        let mut randomness = [0; 32];
        self.platform.fill_random(&mut randomness)?;
        let wrapped = delivery::wrap(encapsulation_key, &randomness, &seed, certificate);
        seed.fill(0);
        randomness.fill(0);
        wrapped
    }

    fn next_tree(&mut self) -> Result<usize> {
        for tree in 0..self.stored.config.trees {
            if self.platform.counter(tree)? < HEIGHT.leaves() {
                return Ok(tree);
            }
        }
        Err("every tree of this CA is used up".into())
    }

    fn key(&mut self, tree: usize) -> Result<SigningKey<D>> {
        let sealed = read_blob(&mut self.platform, tree_slot(tree), 2)?;
        let secret = self.platform.open(&sealed, SECRET_LENGTH)?;
        let (id, seed) = secret.split_at(16);
        Ok(SigningKey::new(HEIGHT, id.try_into()?, seed.try_into()?))
    }

    /// The LMS public key of `tree`, from its identifier and its stored root.
    fn lms_public_key(&mut self, tree: usize) -> Result<[u8; lms::PUBLIC_KEY_LENGTH]> {
        let root = self.platform.read_slot(tree_slot(tree) + 2)?;
        let identifier = match &self.active {
            Some((active, key)) if *active == tree => key.public_key()[8..24].to_vec(),
            _ => {
                let sealed = read_blob(&mut self.platform, tree_slot(tree), 2)?;
                self.platform.open(&sealed, SECRET_LENGTH)?[..16].to_vec()
            }
        };
        Ok(lms::public_key(HEIGHT, identifier[..].try_into()?, &root))
    }

    fn tree_name(&self, tree: usize) -> Name {
        let config = &self.stored.config;
        let identifier: String = self.stored.identifier.iter().map(|byte| format!("{byte:02X}")).collect();
        Name {
            country: Some(config.country.clone()),
            organization: Some(config.organization.clone()),
            organizational_unit: None,
            common_name: format!("{} {identifier}-{tree}", config.ca_common_name),
        }
    }

    fn attestation_name(&self) -> Name {
        let config = &self.stored.config;
        Name {
            country: Some(config.country.clone()),
            organization: Some(config.organization.clone()),
            organizational_unit: Some(cert::ATTESTATION_OU.to_owned()),
            common_name: config.attestation_common_name.clone(),
        }
    }

    pub fn into_platform(self) -> P {
        self.platform
    }
}

/// Why a [`CertificateAuthority`] refused a request.
#[derive(Debug)]
pub enum Refusal {
    NotConfigured,
    AlreadyConfigured,
    Failed(Box<dyn std::error::Error + Send + Sync>),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::NotConfigured => f.write_str("the CA is not configured"),
            Refusal::AlreadyConfigured => f.write_str("the CA is already configured"),
            Refusal::Failed(e) => e.fmt(f),
        }
    }
}

impl From<Box<dyn std::error::Error + Send + Sync>> for Refusal {
    fn from(error: Box<dyn std::error::Error + Send + Sync>) -> Self {
        Refusal::Failed(error)
    }
}

/// A CA as a device runs it, configured or not, for code that does not know its platform.
pub trait CertificateAuthority {
    fn is_configured(&self) -> bool;
    fn trees(&mut self) -> std::result::Result<Vec<Tree>, Refusal>;
    fn configure(&mut self, config: Config) -> std::result::Result<(), Refusal>;
    fn issue(&mut self, public_key: &[u8], aaguid: [u8; 16], not_before: Time) -> std::result::Result<Issued, Refusal>;
    fn new_batch(&mut self, aaguid: [u8; 16], not_before: Time) -> std::result::Result<Issued, Refusal>;
    fn deliver(
        &mut self,
        encapsulation_key: &[u8],
        certificate: &[u8],
    ) -> std::result::Result<(Vec<u8>, Vec<u8>), Refusal>;
}

/// A [`CertificateAuthority`] on platform `P`, whose trees hash with `D`, an implementation of
/// SHA-256.
pub enum State<P, D = sha2::Sha256> {
    Unconfigured(P),
    Configured(Authority<P, D>),
    /// Loading or configuring failed, and the CA needs a restart to try again.
    Broken,
}

impl<P: Platform, D: LmsHash> State<P, D> {
    pub fn load(platform: P) -> Result<Self> {
        Ok(match Authority::load(platform)? {
            Ok(authority) => State::Configured(authority),
            Err(platform) => State::Unconfigured(platform),
        })
    }

    fn authority(&mut self) -> std::result::Result<&mut Authority<P, D>, Refusal> {
        match self {
            State::Configured(authority) => Ok(authority),
            _ => Err(Refusal::NotConfigured),
        }
    }
}

impl<P: Platform, D: LmsHash> CertificateAuthority for State<P, D> {
    fn is_configured(&self) -> bool {
        matches!(self, State::Configured(_))
    }

    fn trees(&mut self) -> std::result::Result<Vec<Tree>, Refusal> {
        match self {
            State::Configured(authority) => Ok(authority.trees()?),
            _ => Ok(Vec::new()),
        }
    }

    fn configure(&mut self, config: Config) -> std::result::Result<(), Refusal> {
        let platform = match std::mem::replace(self, State::Broken) {
            State::Unconfigured(platform) => platform,
            other => {
                let configured = other.is_configured();
                *self = other;
                return Err(if configured { Refusal::AlreadyConfigured } else { Refusal::NotConfigured });
            }
        };
        *self = State::Configured(Authority::configure(platform, config)?);
        Ok(())
    }

    fn issue(&mut self, public_key: &[u8], aaguid: [u8; 16], not_before: Time) -> std::result::Result<Issued, Refusal> {
        Ok(self.authority()?.issue(public_key, aaguid, not_before)?)
    }

    fn new_batch(&mut self, aaguid: [u8; 16], not_before: Time) -> std::result::Result<Issued, Refusal> {
        Ok(self.authority()?.new_batch(aaguid, not_before)?)
    }

    fn deliver(
        &mut self,
        encapsulation_key: &[u8],
        certificate: &[u8],
    ) -> std::result::Result<(Vec<u8>, Vec<u8>), Refusal> {
        Ok(self.authority()?.deliver(encapsulation_key, certificate)?)
    }
}

fn tree_slot(tree: usize) -> usize {
    CONFIG_SLOTS + tree * SLOTS_PER_TREE
}

/// Writes `data` with a magic number and a 2-byte length into the `count` slots from `start`.
///
/// The first slot, which holds the magic number, is erased before and written after the others, so
/// that an interrupted write leaves nothing rather than a mix of the old and the new data.
fn write_blob<P: Platform>(platform: &mut P, start: usize, count: usize, data: &[u8]) -> Result<()> {
    let framed = [&BLOB_MAGIC[..], &(data.len() as u16).to_be_bytes(), data].concat();
    if framed.len() > count * SLOT_LENGTH {
        return Err("the data does not fit its slots".into());
    }
    let mut slots = framed.chunks(SLOT_LENGTH).map(|chunk| {
        let mut slot = [0; SLOT_LENGTH];
        slot[..chunk.len()].copy_from_slice(chunk);
        slot
    });
    let first = slots.next().expect("a blob has a header");
    if platform.read_slot(start)?[..4] == BLOB_MAGIC {
        platform.write_slot(start, &[0; SLOT_LENGTH])?;
    }
    for (i, slot) in slots.enumerate() {
        platform.write_slot(start + 1 + i, &slot)?;
    }
    platform.write_slot(start, &first)
}

/// Reads what `write_blob` wrote, or nothing from slots it did not write.
fn read_blob<P: Platform>(platform: &mut P, start: usize, count: usize) -> Result<Vec<u8>> {
    let first = platform.read_slot(start)?;
    if first[..4] != BLOB_MAGIC {
        return Ok(Vec::new());
    }
    let length = u16::from_be_bytes([first[4], first[5]]) as usize;
    if length + 6 > count * SLOT_LENGTH {
        return Err("corrupt slot data".into());
    }
    let mut framed = first.to_vec();
    for i in 1..(length + 6).div_ceil(SLOT_LENGTH) {
        framed.extend_from_slice(&platform.read_slot(start + i)?);
    }
    Ok(framed[6..6 + length].to_vec())
}

/// A platform in memory, for tests.
pub mod testing {
    use std::collections::HashMap;

    use super::*;

    #[derive(Default)]
    pub struct MemoryPlatform {
        pub slots: HashMap<usize, [u8; SLOT_LENGTH]>,
        pub counters: HashMap<usize, u32>,
        pub random: u64,
        /// Makes the next increments of counters fail, as on a worn-out counter.
        pub failing_increments: bool,
        /// How many more slot writes succeed before the power is cut, if it is.
        pub writes_left: Option<usize>,
    }

    /// A sealing that only tests can use: XOR with a constant and an 8-byte tag.
    const SEAL: u8 = 0x5A;

    impl Platform for MemoryPlatform {
        fn read_slot(&mut self, index: usize) -> Result<[u8; SLOT_LENGTH]> {
            assert!(index < SLOTS);
            Ok(self.slots.get(&index).copied().unwrap_or([0xFF; SLOT_LENGTH]))
        }

        fn write_slot(&mut self, index: usize, data: &[u8; SLOT_LENGTH]) -> Result<()> {
            assert!(index < SLOTS);
            match &mut self.writes_left {
                Some(0) => return Err("the power was cut".into()),
                Some(left) => *left -= 1,
                None => (),
            }
            self.slots.insert(index, *data);
            Ok(())
        }

        fn seal(&mut self, data: &[u8]) -> Result<Vec<u8>> {
            Ok([&[SEAL; 8][..], &data.iter().map(|byte| byte ^ SEAL).collect::<Vec<_>>()].concat())
        }

        fn open(&mut self, sealed: &[u8], length: usize) -> Result<Vec<u8>> {
            match sealed.split_at_checked(8) {
                Some((tag, data)) if tag == [SEAL; 8] && data.len() == length => {
                    Ok(data.iter().map(|byte| byte ^ SEAL).collect())
                }
                _ => Err("can't open the sealed data".into()),
            }
        }

        fn counter(&mut self, tree: usize) -> Result<u32> {
            Ok(self.counters.get(&tree).copied().unwrap_or(0))
        }

        fn increment_counter(&mut self, tree: usize) -> Result<()> {
            if self.failing_increments {
                return Err("the counter failed to increment".into());
            }
            *self.counters.entry(tree).or_default() += 1;
            Ok(())
        }

        fn fill_random(&mut self, buffer: &mut [u8]) -> Result<()> {
            for byte in buffer {
                self.random = self.random.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *byte = (self.random >> 56) as u8;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use sha2::Sha256;

    use super::testing::MemoryPlatform;
    use super::*;
    use crate::cert::Certificate;

    pub fn config(trees: usize) -> Config {
        Config {
            country: "NL".into(),
            organization: "Vendor".into(),
            ca_common_name: "Vendor FIDO Attestation CA".into(),
            attestation_common_name: "Vendor FIDO Attestation".into(),
            ca_issuers: Some("https://pki.example.com/fido/ca.p7c".into()),
            aaguids: vec![[0x42; 16]],
            trees,
        }
    }

    type TestAuthority = Authority<MemoryPlatform, Sha256>;

    #[test]
    fn interrupted_writes_leave_the_old_data_or_nothing() {
        let old = vec![1; 70];
        let new = vec![2; 90];
        for cut in 0..8 {
            let mut platform = MemoryPlatform::default();
            write_blob(&mut platform, 0, 4, &old).unwrap();
            platform.writes_left = Some(cut);
            let written = write_blob(&mut platform, 0, 4, &new).is_ok();
            let read = read_blob(&mut platform, 0, 4).unwrap();
            match written {
                true => assert_eq!(read, new),
                false => assert!(read.is_empty() || read == old, "a cut after {cut} writes left {read:?}"),
            }
        }
    }

    #[test]
    fn issues_certificates_that_verify() {
        let mut ca = TestAuthority::configure(MemoryPlatform::default(), config(2)).unwrap();
        let trees = ca.trees().unwrap();
        assert_eq!(trees.len(), 2);
        assert_ne!(trees[0].public_key, trees[1].public_key);
        let issued = ca.issue(&[7; 1312], [0x42; 16], Time::from_unix(0)).unwrap();
        assert_eq!((issued.tree, issued.leaf), (0, 0));
        let parsed = Certificate::parse(&issued.certificate).unwrap();
        assert_eq!(parsed.issuer, &trees[0].subject[..]);
        assert_eq!(parsed.public_key, [7; 1312]);
        assert_eq!(parsed.aaguid, Some(&[0x42; 16][..]));
        assert_eq!(parsed.authority_key_identifier, Some(&cert::key_identifier(&trees[0].public_key)[..]));
        assert_eq!(parsed.ca_issuers, Some("https://pki.example.com/fido/ca.p7c"));
        let lms_signature = parsed.signature.strip_prefix(&0u32.to_be_bytes()).unwrap();
        let lms_public_key = trees[0].public_key.strip_prefix(&1u32.to_be_bytes()).unwrap();
        lms::verify::<Sha256>(lms_public_key, parsed.tbs_certificate, lms_signature).unwrap();
        assert_eq!(ca.trees().unwrap()[0].next_leaf, 1);
    }

    #[test]
    fn survives_a_restart_and_never_reuses_a_leaf() {
        let ca = TestAuthority::configure(MemoryPlatform::default(), config(1)).unwrap();
        let mut platform = ca.into_platform();
        platform.counters.insert(0, 17);
        let mut ca = TestAuthority::load(platform).ok().unwrap().ok().unwrap();
        assert_eq!(ca.config(), &config(1));
        let first = ca.issue(&[7; 1312], [0x42; 16], Time::from_unix(0)).unwrap();
        let second = ca.issue(&[7; 1312], [0x42; 16], Time::from_unix(0)).unwrap();
        assert_eq!((first.leaf, second.leaf), (17, 18));
    }

    #[test]
    fn moves_to_the_next_tree_and_stops_at_the_end() {
        let ca = TestAuthority::configure(MemoryPlatform::default(), config(2)).unwrap();
        let mut platform = ca.into_platform();
        platform.counters.insert(0, HEIGHT.leaves());
        platform.counters.insert(1, HEIGHT.leaves() - 1);
        let mut ca = TestAuthority::load(platform).ok().unwrap().ok().unwrap();
        let issued = ca.issue(&[7; 1312], [0x42; 16], Time::from_unix(0)).unwrap();
        assert_eq!((issued.tree, issued.leaf), (1, HEIGHT.leaves() - 1));
        assert!(ca.issue(&[7; 1312], [0x42; 16], Time::from_unix(0)).is_err());
    }

    #[test]
    fn refuses_what_it_must_not_sign() {
        let mut ca = TestAuthority::configure(MemoryPlatform::default(), config(1)).unwrap();
        assert!(ca.issue(&[7; 1312], [0x24; 16], Time::from_unix(0)).is_err());
        assert!(ca.issue(&[7; 1311], [0x42; 16], Time::from_unix(0)).is_err());
        let mut platform = ca.into_platform();
        platform.failing_increments = true;
        let mut ca = TestAuthority::load(platform).ok().unwrap().ok().unwrap();
        assert!(ca.issue(&[7; 1312], [0x42; 16], Time::from_unix(0)).is_err());
        assert!(TestAuthority::configure(ca.into_platform(), config(1)).is_err());
    }

    #[test]
    fn states_refuse_what_they_cannot_do() {
        let mut state = State::<_, Sha256>::load(MemoryPlatform::default()).unwrap();
        assert!(!state.is_configured());
        assert!(state.trees().unwrap().is_empty());
        assert!(matches!(state.issue(&[0; 1312], [0x42; 16], Time::from_unix(0)), Err(Refusal::NotConfigured)));
        state.configure(config(1)).unwrap();
        assert!(matches!(state.configure(config(1)), Err(Refusal::AlreadyConfigured)));
        assert_eq!(state.trees().unwrap().len(), 1);
        assert!(state.new_batch([0x42; 16], Time::from_unix(0)).is_ok());

        let State::Configured(authority) = state else { panic!("not configured") };
        let state = State::<_, Sha256>::load(authority.into_platform()).unwrap();
        assert!(state.is_configured());
    }

    #[test]
    fn delivers_its_batch_key_to_authenticators() {
        let mut ca = TestAuthority::configure(MemoryPlatform::default(), config(1)).unwrap();
        let device = delivery::DeviceKeys::derive(&[1; 32]);
        assert!(ca.deliver(&device.encapsulation_key(), &[]).is_err());
        let batch = ca.new_batch([0x42; 16], Time::from_unix(0)).unwrap().certificate;
        let (ciphertext, wrapped) = ca.deliver(&device.encapsulation_key(), &batch).unwrap();
        let seed = device.unwrap(&ciphertext, &wrapped, &batch).unwrap();
        assert_eq!(Certificate::parse(&batch).unwrap().public_key, delivery::ml_dsa_44_public_key(&seed));

        let other = ca.issue(&[7; 1312], [0x42; 16], Time::from_unix(0)).unwrap().certificate;
        assert!(ca.deliver(&device.encapsulation_key(), &other).is_err());
        let mut tampered = batch.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(ca.deliver(&device.encapsulation_key(), &tampered).is_err());

        let replaced = ca.new_batch([0x42; 16], Time::from_unix(0)).unwrap().certificate;
        assert!(ca.deliver(&device.encapsulation_key(), &batch).is_err());
        assert!(ca.deliver(&device.encapsulation_key(), &replaced).is_ok());
    }

    #[test]
    fn refuses_a_tree_that_does_not_match_its_root() {
        let ca = TestAuthority::configure(MemoryPlatform::default(), config(1)).unwrap();
        let mut platform = ca.into_platform();
        let mut root = platform.read_slot(tree_slot(0) + 2).unwrap();
        root[0] ^= 1;
        platform.write_slot(tree_slot(0) + 2, &root).unwrap();
        let mut ca = TestAuthority::load(platform).ok().unwrap().ok().unwrap();
        assert!(ca.issue(&[7; 1312], [0x42; 16], Time::from_unix(0)).is_err());
    }
}
