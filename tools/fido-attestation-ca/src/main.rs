//! The ML-DSA-87 root of post-quantum FIDO attestation, and a tool to make dabao-fido keys CAs,
//! certify their LMS trees, have them issue ML-DSA-44 attestation certificates, provision those
//! into an OpenSK-based authenticator, and check its registrations.

mod attest;
mod bundle;
mod cbor;
mod ctaphid;
mod root;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ciborium::Value;
use ml_dsa::{MlDsa44, SigningKey};

use crate::attest::{Attestation, ES256, EDDSA, ML_DSA_44, ML_DSA_65};
use crate::cbor::{encode, get, int, map};
use crate::ctaphid::{Ctap, Device};
use crate::root::Root;
use fido_attestation::cert::{self, Certificate, Name, Time};
use fido_attestation::Result;

/// A random positive serial number of 16 bytes.
fn random_serial() -> Result<[u8; 16]> {
    let mut random = [0; 16];
    getrandom::fill(&mut random)?;
    Ok(cert::serial_from_random(random))
}

fn now() -> Time {
    Time::from_unix(unix_now())
}

const USAGE: &str = "\
usage:
  fido-attestation-ca root --root DIR --cn NAME [--org ORG] [--country CC]
      Creates an ML-DSA-87 root key, DIR/root.seed, and its certificate, DIR/root.der.
  fido-attestation-ca configure-ca --org ORG --country CC --aaguid HEX... [--trees N]
                                    [--ca-cn NAME] [--cn NAME] [--ca-issuers URL] [--ca-device PATH]
      Makes a dabao-fido key a CA, once, with a touch: it generates N LMS trees of 1024 leaves
      (8 by default), and certifies attestation keys with these AAGUIDs, for subject CN NAME
      (default \"ORG FIDO Attestation\"). --ca-issuers is the URL that certify-ca's bundle is
      served at. With more than one unconfigured key, pass --ca-device.
  fido-attestation-ca ca-info [--ca-device PATH]
      Shows whether a key is a CA, its trees, and how it hashes them.
  fido-attestation-ca certify-ca --root DIR --out FILE [--ca-device PATH]
      Certifies the trees of a CA with the root, and writes the intermediates to FILE,
      a certs-only PKCS #7 bundle (application/pkcs7-mime) to serve at the --ca-issuers URL.
  fido-attestation-ca new-batch --aaguid HEX --out FILE [--ca-device PATH]
      Has the CA chip generate a batch attestation key, which replaces its last one and never
      leaves it, and writes its certificate to FILE.
  fido-attestation-ca provision [--batch FILE] [--enterprise] [--aaguid HEX] [--device PATH]
                                 [--ca-device PATH]
      Programs attestations, and their AAGUID, into an authenticator, with a touch for each: the
      CA chip's batch key of the certificate FILE, encrypted to the authenticator, and a
      certificate for the enterprise key that the authenticator derives itself.
  fido-attestation-ca enable-enterprise [--device PATH]
      Turns enterprise attestation on (authenticatorConfig). Fails if a PIN is set.
  fido-attestation-ca register --rp RP_ID [--enterprise] [--alg ml-dsa-44|ml-dsa-65|es256|ed25519]
                                [--root FILE]... [--intermediates FILE]... [--device PATH]
      Registers a credential and verifies its attestation through an intermediate in the
      --intermediates bundles to one of the --root certificates.
";

const CTAP_MAKE_CREDENTIAL: u8 = 0x01;
const CTAP_CONFIG: u8 = 0x0D;
const CTAP_VENDOR_CONFIGURE: u8 = 0x40;
const CA_CONFIGURE: u8 = 0x61;
const CA_ISSUE: u8 = 0x62;
const CA_NEW_BATCH: u8 = 0x63;
const CA_DELIVER: u8 = 0x64;
const CONFIG_ENABLE_ENTERPRISE_ATTESTATION: i64 = 0x01;
const ENTERPRISE_ATTESTATION_VENDOR_FACILITATED: i64 = 1;
const CTAP_HID_MAX_MESSAGE: usize = 7609;

fn main() -> ExitCode {
    let mut args = Args(std::env::args().skip(1).collect());
    match run(&mut args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &mut Args) -> Result<()> {
    let command = args.0.first().cloned().ok_or(USAGE)?;
    args.0.remove(0);
    match command.as_str() {
        "root" => root(args),
        "configure-ca" => configure_ca(args),
        "ca-info" => ca_info(args),
        "certify-ca" => certify_ca(args),
        "new-batch" => new_batch(args),
        "provision" => provision(args),
        "enable-enterprise" => enable_enterprise(args),
        "register" => register(args),
        "help" | "--help" | "-h" => {
            print!("{USAGE}");
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

fn root(args: &mut Args) -> Result<()> {
    let dir = PathBuf::from(args.required("--root")?);
    let name = Name {
        country: args.option("--country"),
        organization: args.option("--org"),
        organizational_unit: None,
        common_name: args.required("--cn")?,
    };
    args.finish()?;
    Root::create(&dir, &name)?;
    println!("created {}", dir.join(root::CERTIFICATE_FILE).display());
    Ok(())
}

/// A tree of a CA chip, as its INFO and CONFIGURE commands report it.
struct Tree {
    index: u64,
    subject: Vec<u8>,
    public_key: Vec<u8>,
    next_leaf: u64,
}

fn trees(response: &Value) -> Result<(Vec<Tree>, u64)> {
    let leaves = get(response, 3).and_then(Value::as_integer).and_then(|v| u64::try_from(v).ok()).ok_or("no leaf count")?;
    let trees = get(response, 2)
        .and_then(Value::as_array)
        .ok_or("no trees")?
        .iter()
        .map(|tree| {
            let number = |key| get(tree, key).and_then(Value::as_integer).and_then(|v| u64::try_from(v).ok());
            let bytes = |key| get(tree, key).and_then(Value::as_bytes).cloned();
            Some(Tree { index: number(1)?, subject: bytes(2)?, public_key: bytes(3)?, next_leaf: number(4)? })
        })
        .collect::<Option<Vec<_>>>()
        .ok_or("malformed tree")?;
    Ok((trees, leaves))
}

/// Prints the trees, and what the key reported about its CA, of an INFO or CONFIGURE response.
fn print_info(response: &Value) -> Result<()> {
    if let Some(report) = get(response, 4).and_then(Value::as_text) {
        println!("{report}");
    }
    let (trees, leaves) = trees(response)?;
    print_trees(&trees, leaves);
    Ok(())
}

fn print_trees(trees: &[Tree], leaves: u64) {
    for tree in trees {
        let name = attest::common_name(&tree.subject).unwrap_or_default();
        let left = leaves.saturating_sub(tree.next_leaf);
        println!("tree {}: {name}, key identifier {}, {left} of {leaves} leaves left", tree.index, hex(&cert::key_identifier(&tree.public_key)));
    }
}

/// Sends `command` with `parameters` to `device`, and decodes the CBOR response.
fn call(device: &mut impl Ctap, command: u8, parameters: &Value) -> Result<Value> {
    Ok(ciborium::from_reader(&device.cbor(command, &encode(parameters))?[..])?)
}

fn configure_ca(args: &mut Args) -> Result<()> {
    let organization = args.required("--org")?;
    let country = args.required("--country")?;
    let aaguids = args.options("--aaguid").iter().map(|aaguid| parse_aaguid(aaguid)).collect::<Result<Vec<_>>>()?;
    let tree_count: u64 = args.option("--trees").map(|n| n.parse()).transpose()?.unwrap_or(8);
    let ca_common_name = args.option("--ca-cn").unwrap_or_else(|| format!("{organization} FIDO Attestation CA"));
    let common_name = args.option("--cn").unwrap_or_else(|| format!("{organization} FIDO Attestation"));
    let ca_issuers = args.option("--ca-issuers");
    let device = args.option("--ca-device");
    args.finish()?;
    let request = CaRequest { country, organization, ca_common_name, common_name, aaguids, tree_count, ca_issuers };
    let mut device = Device::open_ca(device.as_deref(), false)?;
    println!("touch the key to make it a CA; it then generates {tree_count} trees");
    print_info(&configure(&mut device, request)?)?;
    Ok(())
}

/// What configure-ca asks a CA to be.
struct CaRequest {
    country: String,
    organization: String,
    ca_common_name: String,
    common_name: String,
    aaguids: Vec<[u8; 16]>,
    tree_count: u64,
    ca_issuers: Option<String>,
}

fn configure(ca: &mut impl Ctap, request: CaRequest) -> Result<Value> {
    if request.aaguids.is_empty() {
        return Err("pass at least one --aaguid".into());
    }
    let mut parameters = vec![
        (int(1), Value::Text(request.country)),
        (int(2), Value::Text(request.organization)),
        (int(3), Value::Text(request.ca_common_name)),
        (int(4), Value::Text(request.common_name)),
        (int(5), Value::Array(request.aaguids.iter().map(|aaguid| Value::Bytes(aaguid.to_vec())).collect())),
        (int(6), Value::Integer(request.tree_count.into())),
    ];
    if let Some(url) = request.ca_issuers {
        parameters.push((int(7), Value::Text(url)));
    }
    let response = call(ca, CA_CONFIGURE, &map(parameters))?;
    trees(&response)?;
    Ok(response)
}

fn ca_info(args: &mut Args) -> Result<()> {
    let device = args.option("--ca-device");
    args.finish()?;
    let mut device = match device {
        Some(path) => Device::open_ca(Some(&path), true)?,
        None => Device::open_ca(None, true).or_else(|_| Device::open_ca(None, false))?,
    };
    let response = call(&mut device, ctaphid::CA_INFO, &map(vec![]))?;
    let configured = get(&response, 1).and_then(Value::as_bool) == Some(true);
    println!("{}", if configured { "a configured CA" } else { "not a CA yet" });
    print_info(&response)
}

fn certify_ca(args: &mut Args) -> Result<()> {
    let root = Root::open(Path::new(&args.required("--root")?))?;
    let out = PathBuf::from(args.required("--out")?);
    let device = args.option("--ca-device");
    args.finish()?;
    let mut device = Device::open_ca(device.as_deref(), true)?;
    let (bundle, response) = certify(&mut device, &root)?;
    fs::write(&out, bundle)?;
    print_info(&response)?;
    println!("wrote {} intermediates to {}", trees(&response)?.0.len(), out.display());
    Ok(())
}

/// Has `root` certify the trees of `ca`, and returns the bundle of the intermediates.
fn certify(ca: &mut impl Ctap, root: &Root) -> Result<(Vec<u8>, Value)> {
    let response = call(ca, ctaphid::CA_INFO, &map(vec![]))?;
    if get(&response, 1).and_then(Value::as_bool) != Some(true) {
        return Err("the CA is not configured; run configure-ca".into());
    }
    let (trees, _) = trees(&response)?;
    let intermediates = trees.iter().map(|tree| root.certify(&tree.subject, &tree.public_key)).collect::<Result<Vec<_>>>()?;
    Ok((bundle::encode(&intermediates), response))
}

fn new_batch(args: &mut Args) -> Result<()> {
    let aaguid = parse_aaguid(&args.required("--aaguid")?)?;
    let out = PathBuf::from(args.required("--out")?);
    let device = args.option("--ca-device");
    args.finish()?;
    if out.exists() {
        return Err(format!("{} exists", out.display()).into());
    }
    let mut device = Device::open_ca(device.as_deref(), true)?;
    fs::write(&out, request_batch(&mut device, aaguid, unix_now())?)?;
    println!("wrote the certificate of a new batch key to {}; the key stays on the CA", out.display());
    Ok(())
}

/// Has `ca` generate a batch key, and returns its certificate.
fn request_batch(ca: &mut impl Ctap, aaguid: [u8; 16], not_before: u64) -> Result<Vec<u8>> {
    let parameters = map(vec![(int(1), Value::Bytes(aaguid.to_vec())), (int(2), Value::Integer(not_before.into()))]);
    let response = call(ca, CA_NEW_BATCH, &parameters)?;
    let certificate = get(&response, 1).and_then(Value::as_bytes).ok_or("no certificate")?.clone();
    if Certificate::parse(&certificate)?.aaguid != Some(&aaguid[..]) {
        return Err("the CA certified another AAGUID".into());
    }
    Ok(certificate)
}

/// Has `ca` certify the enterprise attestation key `public_key` of an authenticator.
fn certify_enterprise(ca: &mut impl Ctap, public_key: &[u8], aaguid: [u8; 16], not_before: u64) -> Result<Vec<u8>> {
    let parameters = map(vec![
        (int(1), Value::Bytes(public_key.to_vec())),
        (int(2), Value::Bytes(aaguid.to_vec())),
        (int(3), Value::Integer(not_before.into())),
    ]);
    let response = call(ca, CA_ISSUE, &parameters)?;
    let certificate = get(&response, 1).and_then(Value::as_bytes).ok_or("no certificate")?.clone();
    let parsed = Certificate::parse(&certificate)?;
    if parsed.public_key != public_key || parsed.aaguid != Some(&aaguid[..]) {
        return Err("the CA certified another key or AAGUID".into());
    }
    Ok(certificate)
}

/// Has `ca` encrypt the key of `batch` to the authenticator with `encapsulation_key`. Returns the
/// delivery for VendorConfigure.
fn deliver_batch(ca: &mut impl Ctap, encapsulation_key: &[u8], batch: &[u8]) -> Result<Value> {
    let parameters = map(vec![(int(1), Value::Bytes(encapsulation_key.to_vec())), (int(2), Value::Bytes(batch.to_vec()))]);
    let response = call(ca, CA_DELIVER, &parameters)?;
    let field = |key| get(&response, key).and_then(Value::as_bytes).cloned().ok_or("malformed delivery");
    Ok(map(vec![
        (int(1), Value::Bytes(batch.to_vec())),
        (int(2), Value::Bytes(field(1)?)),
        (int(3), Value::Bytes(field(2)?)),
    ]))
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("the clock is after 1970").as_secs()
}

fn provision(args: &mut Args) -> Result<()> {
    let batch = args.option("--batch").map(fs::read).transpose()?;
    let enterprise = args.flag("--enterprise");
    let aaguid = args.option("--aaguid").map(|aaguid| parse_aaguid(&aaguid)).transpose()?;
    let device = args.option("--device");
    let ca_device = args.option("--ca-device");
    args.finish()?;
    let mut authenticator = Device::open(device.as_deref())?;
    let mut ca = Device::open_ca(ca_device.as_deref(), true)?;
    let (batch, enterprise) = provision_with(&mut authenticator, &mut ca, batch.as_deref(), enterprise, aaguid)?;
    println!("ML-DSA-44 batch attestation:      {}", yes_no(batch));
    println!("ML-DSA-44 enterprise attestation: {}", yes_no(enterprise));
    println!("A programmed attestation, or the AAGUID once one is, is never overwritten.");
    Ok(())
}

/// Provisions `authenticator` with the batch key of the certificate `batch` and, if `enterprise`,
/// an enterprise certificate, both from `ca`. Returns whether the authenticator has each.
fn provision_with(
    authenticator: &mut impl Ctap,
    ca: &mut impl Ctap,
    batch: Option<&[u8]>,
    enterprise: bool,
    aaguid: Option<[u8; 16]>,
) -> Result<(bool, bool)> {
    let batch_aaguid = match batch {
        Some(batch) => {
            let aaguid = Certificate::parse(batch)?.aaguid.ok_or("the batch certificate has no AAGUID")?;
            Some(<[u8; 16]>::try_from(aaguid).map_err(|_| "the AAGUID is not 16 bytes")?)
        }
        None => None,
    };
    let aaguid = match (aaguid, batch_aaguid) {
        (Some(a), Some(b)) if a != b => return Err("--aaguid is not the AAGUID of the batch certificate".into()),
        (a, b) => a.or(b).ok_or("pass --batch, or --enterprise with --aaguid")?,
    };
    if batch.is_none() && !enterprise {
        return Err("pass --batch, --enterprise or both".into());
    }

    let keys = call(authenticator, CTAP_VENDOR_CONFIGURE, &map(vec![(int(6), Value::Bool(true))]))?;
    let key = |k| get(&keys, k).and_then(Value::as_bytes).cloned().ok_or("the authenticator gave no device keys");
    let (encapsulation_key, enterprise_public_key) = (key(5)?, key(6)?);

    let mut response = None;
    if let Some(batch) = batch {
        let delivery = deliver_batch(ca, &encapsulation_key, batch)?;
        let parameters = map(vec![(int(5), Value::Bytes(aaguid.to_vec())), (int(7), delivery)]);
        response = Some(call(authenticator, CTAP_VENDOR_CONFIGURE, &parameters)?);
    }
    if enterprise {
        let certificate = certify_enterprise(ca, &enterprise_public_key, aaguid, unix_now())?;
        let parameters = map(vec![(int(5), Value::Bytes(aaguid.to_vec())), (int(8), Value::Bytes(certificate))]);
        response = Some(call(authenticator, CTAP_VENDOR_CONFIGURE, &parameters)?);
    }
    let response = response.expect("something was provisioned");
    let programmed = |key| get(&response, key).and_then(Value::as_bool).unwrap_or(false);
    Ok((programmed(3), programmed(4)))
}

fn enable_enterprise(args: &mut Args) -> Result<()> {
    let device = args.option("--device");
    args.finish()?;
    let mut device = Device::open(device.as_deref())?;
    enable_enterprise_on(&mut device)?;
    println!("enterprise attestation enabled");
    Ok(())
}

fn enable_enterprise_on(authenticator: &mut impl Ctap) -> Result<()> {
    authenticator.cbor(CTAP_CONFIG, &encode(&map(vec![(int(1), int(CONFIG_ENABLE_ENTERPRISE_ATTESTATION))])))?;
    Ok(())
}

fn register(args: &mut Args) -> Result<()> {
    let rp_id = args.required("--rp")?;
    let enterprise = args.flag("--enterprise");
    let alg = match args.option("--alg").as_deref().unwrap_or("ml-dsa-44") {
        "ml-dsa-44" => ML_DSA_44,
        "ml-dsa-65" => ML_DSA_65,
        "es256" => ES256,
        "ed25519" => EDDSA,
        other => return Err(format!("unknown algorithm {other}").into()),
    };
    let roots = args.options("--root").into_iter().map(fs::read).collect::<std::io::Result<Vec<_>>>()?;
    let mut intermediates = Vec::new();
    for path in args.options("--intermediates") {
        intermediates.extend(bundle::decode(&fs::read(&path)?).map_err(|e| format!("{path}: {e}"))?);
    }
    let device = args.option("--device");
    args.finish()?;
    let mut device = Device::open(device.as_deref())?;
    let (credential, attestation, length) = register_with(&mut device, &rp_id, enterprise, alg, &roots, &intermediates)?;
    println!("response: {length} of {CTAP_HID_MAX_MESSAGE} bytes");
    println!("credential: alg {}, AAGUID {}", credential.alg, hex(&credential.aaguid));
    match attestation {
        Attestation::SelfAttestation { verified: true } => println!("attestation: self, signature verified"),
        Attestation::SelfAttestation { verified: false } => {
            println!("attestation: self, signature not checked for this algorithm")
        }
        Attestation::Certified { enterprise, issuer } => println!(
            "attestation: {}, ML-DSA-44 signature verified, certified by {issuer} (LMS) under the ML-DSA-87 root",
            if enterprise { "enterprise" } else { "batch" }
        ),
    }
    Ok(())
}

/// Registers a credential with `authenticator` and verifies its attestation. Returns the
/// credential, its attestation, and the length of the response.
fn register_with(
    authenticator: &mut impl Ctap,
    rp_id: &str,
    enterprise: bool,
    alg: i64,
    roots: &[Vec<u8>],
    intermediates: &[Vec<u8>],
) -> Result<(attest::AttestedCredential, Attestation, usize)> {
    let mut client_data_hash = [0u8; 32];
    getrandom::fill(&mut client_data_hash)?;
    let mut user_id = [0u8; 16];
    getrandom::fill(&mut user_id)?;
    let mut parameters = vec![
        (int(1), Value::Bytes(client_data_hash.to_vec())),
        (int(2), map(vec![(Value::Text("id".into()), Value::Text(rp_id.into()))])),
        (
            int(3),
            map(vec![
                (Value::Text("id".into()), Value::Bytes(user_id.to_vec())),
                (Value::Text("name".into()), Value::Text("fido-attestation-ca".into())),
            ]),
        ),
        (
            int(4),
            Value::Array(vec![map(vec![
                (Value::Text("alg".into()), int(alg)),
                (Value::Text("type".into()), Value::Text("public-key".into())),
            ])]),
        ),
    ];
    if enterprise {
        parameters.push((int(0x0A), int(ENTERPRISE_ATTESTATION_VENDOR_FACILITATED)));
    }
    let response = authenticator.cbor(CTAP_MAKE_CREDENTIAL, &encode(&map(parameters)))?;
    let registration = attest::parse_make_credential(&response)?;
    let (credential, attestation) = attest::verify(&registration, &client_data_hash, rp_id, roots, intermediates)?;
    Ok((credential, attestation, response.len() + 1))
}

fn parse_aaguid(text: &str) -> Result<[u8; 16]> {
    let digits: String = text.chars().filter(|c| *c != '-').collect();
    if digits.len() != 32 {
        return Err("an AAGUID is 16 bytes of hex".into());
    }
    let mut aaguid = [0u8; 16];
    for (i, byte) in aaguid.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digits[2 * i..2 * i + 2], 16).map_err(|_| "an AAGUID is hex")?;
    }
    Ok(aaguid)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn yes_no(value: bool) -> &'static str {
    if value { "programmed" } else { "not programmed" }
}

struct Args(Vec<String>);

impl Args {
    fn option(&mut self, name: &str) -> Option<String> {
        let i = self.0.iter().position(|arg| arg == name)?;
        self.0.remove(i);
        (i < self.0.len()).then(|| self.0.remove(i))
    }

    fn options(&mut self, name: &str) -> Vec<String> {
        let mut values = Vec::new();
        while let Some(value) = self.option(name) {
            values.push(value);
        }
        values
    }

    fn required(&mut self, name: &str) -> Result<String> {
        self.option(name).ok_or_else(|| format!("missing {name}\n\n{USAGE}").into())
    }

    fn flag(&mut self, name: &str) -> bool {
        let found = self.0.iter().position(|arg| arg == name);
        if let Some(i) = found {
            self.0.remove(i);
        }
        found.is_some()
    }

    fn finish(&self) -> Result<()> {
        match self.0.first() {
            Some(arg) => Err(format!("unexpected argument {arg}\n\n{USAGE}").into()),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod end_to_end;

#[cfg(test)]
mod tests {
    use fido_attestation::authority::testing::MemoryPlatform;
    use fido_attestation::authority::{Authority, Config};
    use lms_signature::lms::{LmsSha256M32H10, Signature, VerifyingKey};
    use lms_signature::ots::LmsOtsSha256N32W8;
    use sha2::{Digest, Sha256};
    use signature::Verifier;

    use fido_attestation::delivery::{ml_dsa_44_public_key, DeviceKeys};

    use super::*;
    use crate::attest::Registration;

    const AAGUID: [u8; 16] = [0x42; 16];
    const OTHER_AAGUID: [u8; 16] = [0x24; 16];
    const CA_ISSUERS: &str = "https://pki.example.com/fido/intermediates.p7c";
    const RP_ID: &str = "example.com";
    const CLIENT_DATA_HASH: [u8; 32] = [0x33; 32];
    /// What opensk-core adds to its estimate of a MakeCredential response
    /// (MAKE_CREDENTIAL_RESPONSE_OVERHEAD), and the length of an ML-DSA-44 signature.
    const CORE_OVERHEAD: usize = 128;
    const ML_DSA_44_SIGNATURE_LENGTH: usize = 2420;

    type Chip = Authority<MemoryPlatform, Sha256>;

    /// A root, a CA chip with two trees that the root certified, and the bundle of those.
    struct Pki {
        root: Root,
        chip: Chip,
        bundle: Vec<u8>,
    }

    fn new_pki(name: &str) -> Pki {
        let dir = std::env::temp_dir().join(format!("fido-attestation-ca-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let root_name = Name {
            country: Some("NL".into()),
            organization: Some("Test Vendor".into()),
            organizational_unit: None,
            common_name: format!("{name} root"),
        };
        let root = Root::create(&dir, &root_name).unwrap();
        assert!(Root::open(&dir).is_ok());
        let config = Config {
            country: "NL".into(),
            organization: "Test Vendor".into(),
            ca_common_name: "Test Vendor FIDO Attestation CA".into(),
            attestation_common_name: "Test Vendor FIDO Attestation".into(),
            ca_issuers: Some(CA_ISSUERS.into()),
            aaguids: vec![AAGUID, OTHER_AAGUID],
            trees: 2,
        };
        let platform = MemoryPlatform { random: name.len() as u64, ..Default::default() };
        let mut chip = Chip::configure(platform, config).unwrap();
        let intermediates: Vec<_> =
            chip.trees().unwrap().iter().map(|tree| root.certify(&tree.subject, &tree.public_key).unwrap()).collect();
        Pki { root, chip, bundle: bundle::encode(&intermediates) }
    }

    impl Ctap for Pki {
        fn cbor(&mut self, command: u8, parameters: &[u8]) -> Result<Vec<u8>> {
            Ok(encode(&self.send(command, &ciborium::from_reader(parameters)?)?))
        }
    }

    impl Pki {
        /// Sends a command to the CA as dabao-fido does.
        fn send(&mut self, command: u8, parameters: &Value) -> Result<Value> {
            let field = |key| get(parameters, key).and_then(Value::as_bytes).unwrap().clone();
            match command {
                CA_ISSUE => {
                    let aaguid = field(2)[..].try_into().unwrap();
                    let issued = self.chip.issue(&field(1), aaguid, Time::from_unix(1_798_502_400))?;
                    Ok(map(vec![(int(1), Value::Bytes(issued.certificate))]))
                }
                CA_DELIVER => {
                    let (ciphertext, wrapped) = self.chip.deliver(&field(1), &field(2))?;
                    Ok(map(vec![(int(1), Value::Bytes(ciphertext)), (int(2), Value::Bytes(wrapped))]))
                }
                _ => panic!("unexpected command {command:#04x}"),
            }
        }

        /// Provisions the enterprise attestation of the authenticator with `secret`, and returns its
        /// seed and certificate.
        fn enterprise(&mut self, secret: &[u8; 32], aaguid: [u8; 16]) -> ([u8; 32], Vec<u8>) {
            let keys = DeviceKeys::derive(secret);
            let public_key = keys.enterprise_public_key();
            let certificate =
                certify_enterprise(self, &public_key, aaguid, 1_798_502_400).unwrap();
            (keys.enterprise_seed, certificate)
        }

        /// Provisions the batch attestation of `batch` into the authenticator with `secret` as
        /// opensk-core does, and returns its seed and what the host saw.
        fn batch(&mut self, secret: &[u8; 32], batch: &[u8]) -> Result<([u8; 32], Vec<u8>)> {
            let keys = DeviceKeys::derive(secret);
            let delivery = deliver_batch(self, &keys.encapsulation_key(), batch)?;
            let field = |key| get(&delivery, key).and_then(Value::as_bytes).unwrap().clone();
            let seed = keys.unwrap(&field(2), &field(3), &field(1))?;
            Ok((seed, encode(&delivery)))
        }

        fn roots(&self) -> Vec<Vec<u8>> {
            vec![self.root.certificate.clone()]
        }

        fn intermediates(&self) -> Vec<Vec<u8>> {
            bundle::decode(&self.bundle).unwrap()
        }
    }

    /// authData as opensk-core makes it for a new credential: rpIdHash, the flags UP and AT, a
    /// counter of 0, the AAGUID, a credential ID of 241 bytes (CBOR_CREDENTIAL_ID_SIZE) and the
    /// public key.
    fn auth_data(cose_key: Value) -> Vec<u8> {
        let mut out = Sha256::digest(RP_ID).to_vec();
        out.push(0x41);
        out.extend([0; 4]);
        out.extend(AAGUID);
        out.extend(241u16.to_be_bytes());
        out.extend([0xC0; 241]);
        out.extend(encode(&cose_key));
        out
    }

    fn akp_key(alg: i64, public_key: Vec<u8>) -> Value {
        map(vec![(int(1), int(7)), (int(3), int(alg)), (int(-1), Value::Bytes(public_key))])
    }

    fn ec2_key() -> Value {
        map(vec![
            (int(1), int(2)),
            (int(3), int(ES256)),
            (int(-1), int(1)),
            (int(-2), Value::Bytes(vec![1; 32])),
            (int(-3), Value::Bytes(vec![2; 32])),
        ])
    }

    /// The CBOR of a MakeCredential response, as opensk-core encodes it.
    fn response(auth_data: &[u8], alg: i64, signature: Vec<u8>, certificate: Option<&[u8]>) -> Vec<u8> {
        let mut statement =
            vec![(Value::Text("alg".into()), int(alg)), (Value::Text("sig".into()), Value::Bytes(signature))];
        if let Some(certificate) = certificate {
            statement.push((Value::Text("x5c".into()), Value::Array(vec![Value::Bytes(certificate.to_vec())])));
        }
        let mut entries = vec![
            (int(1), Value::Text("packed".into())),
            (int(2), Value::Bytes(auth_data.to_vec())),
            (int(3), map(statement)),
        ];
        if certificate.is_some() {
            entries.push((int(4), Value::Bool(true)));
        }
        encode(&map(entries))
    }

    fn sign_ml_dsa_44(seed: &[u8; 32], message: &[u8]) -> Vec<u8> {
        let key = SigningKey::<MlDsa44>::from_seed(&(*seed).into());
        key.expanded_key().sign_internal(&[&[0, 0], message], &[0x11; 32].into()).encode().to_vec()
    }

    fn signed(auth_data: &[u8]) -> Vec<u8> {
        [auth_data, &CLIENT_DATA_HASH].concat()
    }

    fn verify(response: &[u8], roots: &[Vec<u8>], intermediates: &[Vec<u8>]) -> Result<Attestation> {
        let registration: Registration = attest::parse_make_credential(response)?;
        attest::verify(&registration, &CLIENT_DATA_HASH, RP_ID, roots, intermediates).map(|(_, attestation)| attestation)
    }

    #[test]
    fn certified_registrations_verify_and_their_size_is_estimated() {
        let mut pki = new_pki("sizes");
        let (seed, certificate) = pki.enterprise(&[5; 32], AAGUID);
        let parsed = Certificate::parse(&certificate).unwrap();
        assert_eq!(parsed.ca_issuers, Some(CA_ISSUERS));
        let credentials = [
            ("ES256", ec2_key()),
            ("ML-DSA-44", akp_key(ML_DSA_44, ml_dsa_44_public_key(&[7; 32]))),
            ("ML-DSA-65", akp_key(ML_DSA_65, vec![0x65; 1952])),
        ];
        let mut fits = Vec::new();
        for (name, cose_key) in credentials {
            let auth_data = auth_data(cose_key);
            let signature = sign_ml_dsa_44(&seed, &signed(&auth_data));
            assert_eq!(signature.len(), ML_DSA_44_SIGNATURE_LENGTH);
            let response = response(&auth_data, ML_DSA_44, signature, Some(&certificate));
            let attestation = verify(&response, &pki.roots(), &pki.intermediates()).unwrap();
            assert!(matches!(attestation, Attestation::Certified { enterprise: true, ref issuer } if issuer.ends_with("-0")));
            // The status byte comes before the CBOR.
            let size = 1 + response.len();
            let estimate = auth_data.len() + ML_DSA_44_SIGNATURE_LENGTH + certificate.len() + CORE_OVERHEAD;
            eprintln!("{name}: {size} bytes, certificate {} bytes, opensk-core estimates {estimate}", certificate.len());
            assert!(size <= estimate);
            if estimate <= CTAP_HID_MAX_MESSAGE {
                fits.push(name);
            } else {
                assert!(size > CTAP_HID_MAX_MESSAGE - CORE_OVERHEAD);
            }
        }
        assert_eq!(fits, ["ES256", "ML-DSA-44"]);
    }

    #[test]
    fn another_lms_implementation_verifies_the_chip() {
        let mut pki = new_pki("crosscheck");
        let tree = &pki.chip.trees().unwrap()[0];
        let public_key = VerifyingKey::<LmsSha256M32H10<LmsOtsSha256N32W8>>::try_from(&tree.public_key[4..]).unwrap();
        for _ in 0..3 {
            let (_, certificate) = pki.enterprise(&[5; 32], AAGUID);
            let parsed = Certificate::parse(&certificate).unwrap();
            let signature = Signature::try_from(&parsed.signature[4..]).unwrap();
            public_key.verify(parsed.tbs_certificate, &signature).unwrap();
        }
    }

    #[test]
    fn forged_attestations_are_rejected() {
        let mut pki = new_pki("forged");
        let (seed, certificate) = pki.enterprise(&[5; 32], AAGUID);
        let auth_data = auth_data(ec2_key());
        let good = |certificate: &[u8]| {
            response(&auth_data, ML_DSA_44, sign_ml_dsa_44(&seed, &signed(&auth_data)), Some(certificate))
        };
        assert!(verify(&good(&certificate), &pki.roots(), &pki.intermediates()).is_ok());

        let other = new_pki("other");
        assert!(verify(&good(&certificate), &other.roots(), &pki.intermediates()).is_err());
        let missing = verify(&good(&certificate), &pki.roots(), &other.intermediates()).err().unwrap().to_string();
        assert!(missing.contains(CA_ISSUERS), "{missing}");
        let both_roots = [other.roots(), pki.roots()].concat();
        let both_intermediates = [other.intermediates(), pki.intermediates()].concat();
        assert!(verify(&good(&certificate), &both_roots, &both_intermediates).is_ok());
        // The other root did not certify this chip's trees.
        assert!(verify(&good(&certificate), &other.roots(), &both_intermediates).is_err());

        let mut tampered = certificate.clone();
        let subject_name = Certificate::parse(&certificate).unwrap().subject.to_vec();
        let at = certificate.windows(subject_name.len()).position(|w| w == subject_name).unwrap();
        tampered[at + subject_name.len() - 1] ^= 1;
        assert!(verify(&good(&tampered), &pki.roots(), &pki.intermediates()).is_err());

        let mut tampered_intermediate = pki.intermediates();
        let last = tampered_intermediate[0].len() - 1;
        tampered_intermediate[0][last] ^= 1;
        tampered_intermediate[1][last] ^= 1;
        assert!(verify(&good(&certificate), &pki.roots(), &tampered_intermediate).is_err());

        let wrong_key = response(&auth_data, ML_DSA_44, sign_ml_dsa_44(&[6; 32], &signed(&auth_data)), Some(&certificate));
        assert!(verify(&wrong_key, &pki.roots(), &pki.intermediates()).is_err());

        let (_, other_aaguid) = pki.enterprise(&[5; 32], OTHER_AAGUID);
        assert!(verify(&good(&other_aaguid), &pki.roots(), &pki.intermediates()).is_err());
    }

    #[test]
    fn batch_keys_reach_authenticators_but_not_the_host() {
        let mut pki = new_pki("batch");
        let batch = pki.chip.new_batch(AAGUID, Time::from_unix(1_798_502_400)).unwrap().certificate;
        let (seed, seen_by_host) = pki.batch(&[5; 32], &batch).unwrap();
        let (other_seed, _) = pki.batch(&[6; 32], &batch).unwrap();
        assert_eq!(seed, other_seed);
        assert!(!seen_by_host.windows(32).any(|window| window == seed));

        let auth_data = auth_data(ec2_key());
        let registration = response(&auth_data, ML_DSA_44, sign_ml_dsa_44(&seed, &signed(&auth_data)), Some(&batch));
        assert!(verify(&registration, &pki.roots(), &pki.intermediates()).is_ok());

        let other = DeviceKeys::derive(&[6; 32]).encapsulation_key();
        let delivery = deliver_batch(&mut pki, &other, &batch).unwrap();
        let field = |key| get(&delivery, key).and_then(Value::as_bytes).unwrap().clone();
        assert!(DeviceKeys::derive(&[5; 32]).unwrap(&field(2), &field(3), &batch).is_err());

        let (_, enterprise) = pki.enterprise(&[5; 32], AAGUID);
        assert!(pki.batch(&[5; 32], &enterprise).is_err());
    }

    #[test]
    fn self_attestation_verifies() {
        let seed = [9; 32];
        let auth_data = auth_data(akp_key(ML_DSA_44, ml_dsa_44_public_key(&seed)));
        let response = response(&auth_data, ML_DSA_44, sign_ml_dsa_44(&seed, &signed(&auth_data)), None);
        assert!(matches!(verify(&response, &[], &[]).unwrap(), Attestation::SelfAttestation { verified: true }));
    }

    #[test]
    fn bundles_hold_certificates() {
        let pki = new_pki("bundle");
        let intermediates = pki.intermediates();
        assert_eq!(intermediates.len(), 2);
        assert_eq!(bundle::decode(&pki.root.certificate).unwrap(), pki.roots());
        assert_eq!(bundle::decode(&bundle::encode(&intermediates)).unwrap().len(), 2);
    }
}
