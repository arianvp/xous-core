//! Both keys as opensk-core runs them, with the CA in memory, driven by the commands of the tool
//! as they drive two dabaos over USB.

use std::time::Instant;

use fido_attestation::authority::testing::MemoryPlatform;
use fido_attestation::authority::State;
use opensk_core::ctap::data_formats::EnterpriseAttestationMode;
use opensk_core::ctap::{Channel, CtapState};
use opensk_core::env::test::TestEnv;

use super::*;
use crate::ctaphid::status;

const AAGUID: [u8; 16] = [0x42; 16];
const RP_ID: &str = "example.com";
const NOT_BEFORE: u64 = 1_798_502_400;
const CID: [u8; 4] = [0x12, 0x34, 0x56, 0x78];

/// A key that runs opensk-core with a CA, as dabao-fido does.
struct Key {
    env: TestEnv,
    state: CtapState,
}

impl Key {
    fn new(seed: u64) -> Key {
        let mut env = TestEnv::new();
        env.rng().seed_from_u64(seed);
        env.customization_mut().set_use_batch_attestation(true);
        env.customization_mut()
            .setup_enterprise_attestation(Some(EnterpriseAttestationMode::VendorFacilitated), Some(vec![RP_ID.into()]));
        env.set_certificate_authority(Box::new(State::<_, sha2::Sha256>::load(MemoryPlatform::default()).unwrap()));
        let state = CtapState::new(&mut env, Instant::now());
        Key { env, state }
    }
}

impl Ctap for Key {
    fn cbor(&mut self, command: u8, parameters: &[u8]) -> Result<Vec<u8>> {
        let message = [&[command][..], parameters].concat();
        status(self.state.process_command(&mut self.env, &message, Channel::MainHid(CID), Instant::now()))
    }
}

fn request(trees: u64) -> CaRequest {
    CaRequest {
        country: "NL".into(),
        organization: "Test Vendor".into(),
        ca_common_name: "Test Vendor FIDO Attestation CA".into(),
        common_name: "Test Vendor FIDO Attestation".into(),
        aaguids: vec![AAGUID],
        tree_count: trees,
        ca_issuers: Some("https://pki.example.com/fido/intermediates.p7c".into()),
    }
}

fn root(name: &str) -> Root {
    let dir = std::env::temp_dir().join(format!("fido-attestation-ca-e2e-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let name = Name {
        country: Some("NL".into()),
        organization: Some("Test Vendor".into()),
        organizational_unit: None,
        common_name: "Test root".into(),
    };
    Root::create(&dir, &name).unwrap()
}

#[test]
fn two_keys_provision_and_register() {
    let root = root("provision");
    let roots = vec![root.certificate.clone()];
    let mut ca = Key::new(1);
    let mut authenticator = Key::new(2);

    assert!(certify(&mut ca, &root).is_err(), "an unconfigured CA has nothing to certify");
    assert!(request_batch(&mut ca, AAGUID, NOT_BEFORE).is_err());
    let (trees, leaves) = super::trees(&configure(&mut ca, request(1)).unwrap()).unwrap();
    assert_eq!((trees.len(), leaves), (1, 1024));
    assert!(configure(&mut ca, request(1)).is_err(), "a CA is configured once");
    let (bundle, _) = certify(&mut ca, &root).unwrap();
    let intermediates = bundle::decode(&bundle).unwrap();

    let (_, attestation, _) = register_with(&mut authenticator, RP_ID, false, ES256, &roots, &intermediates).unwrap();
    assert!(matches!(attestation, Attestation::SelfAttestation { .. }), "nothing is provisioned yet");

    let batch = request_batch(&mut ca, AAGUID, NOT_BEFORE).unwrap();
    assert_eq!(provision_with(&mut authenticator, &mut ca, Some(&batch), true, None).unwrap(), (true, true));

    for alg in [ES256, EDDSA, ML_DSA_44] {
        let (credential, attestation, length) =
            register_with(&mut authenticator, RP_ID, false, alg, &roots, &intermediates).unwrap();
        assert_eq!(credential.aaguid[..], AAGUID);
        assert!(length <= CTAP_HID_MAX_MESSAGE, "{length} bytes for alg {alg}");
        assert!(matches!(attestation, Attestation::Certified { enterprise: false, .. }), "alg {alg}: {attestation:?}");
    }

    enable_enterprise_on(&mut authenticator).unwrap();
    let (_, attestation, _) = register_with(&mut authenticator, RP_ID, true, ES256, &roots, &intermediates).unwrap();
    assert!(matches!(attestation, Attestation::Certified { enterprise: true, .. }), "{attestation:?}");

    let mut other = Key::new(3);
    assert_eq!(provision_with(&mut other, &mut ca, Some(&batch), false, None).unwrap(), (true, false));
    let (_, attestation, _) = register_with(&mut other, RP_ID, false, ES256, &roots, &intermediates).unwrap();
    assert!(matches!(attestation, Attestation::Certified { enterprise: false, .. }));
}

#[test]
fn keys_refuse_what_they_must_not_take() {
    let root = root("refuse");
    let mut ca = Key::new(1);
    configure(&mut ca, request(1)).unwrap();
    let old_batch = request_batch(&mut ca, AAGUID, NOT_BEFORE).unwrap();
    let batch = request_batch(&mut ca, AAGUID, NOT_BEFORE).unwrap();
    let mut authenticator = Key::new(2);

    assert!(provision_with(&mut authenticator, &mut ca, Some(&old_batch), false, None).is_err(), "a replaced batch");

    let keys = call(&mut authenticator, CTAP_VENDOR_CONFIGURE, &map(vec![(int(6), Value::Bool(true))])).unwrap();
    let encapsulation_key = get(&keys, 5).and_then(Value::as_bytes).unwrap().clone();
    let other_keys = call(&mut Key::new(4), CTAP_VENDOR_CONFIGURE, &map(vec![(int(6), Value::Bool(true))])).unwrap();
    let other_encapsulation_key = get(&other_keys, 5).and_then(Value::as_bytes).unwrap().clone();
    assert_ne!(encapsulation_key, other_encapsulation_key);
    let delivery = deliver_batch(&mut ca, &other_encapsulation_key, &batch).unwrap();
    let parameters = map(vec![(int(5), Value::Bytes(AAGUID.to_vec())), (int(7), delivery)]);
    assert!(call(&mut authenticator, CTAP_VENDOR_CONFIGURE, &parameters).is_err(), "a delivery to another key");

    let other_public_key = get(&other_keys, 6).and_then(Value::as_bytes).unwrap().clone();
    let certificate = certify_enterprise(&mut ca, &other_public_key, AAGUID, NOT_BEFORE).unwrap();
    let parameters = map(vec![(int(5), Value::Bytes(AAGUID.to_vec())), (int(8), Value::Bytes(certificate))]);
    assert!(call(&mut authenticator, CTAP_VENDOR_CONFIGURE, &parameters).is_err(), "another key's certificate");

    let (bundle, _) = certify(&mut ca, &root).unwrap();
    let (_, attestation, _) = register_with(
        &mut authenticator,
        RP_ID,
        false,
        ES256,
        &[root.certificate.clone()],
        &bundle::decode(&bundle).unwrap(),
    )
    .unwrap();
    assert!(matches!(attestation, Attestation::SelfAttestation { .. }), "nothing was taken");
}

/// authenticatorConfig as libfido2 sends it once a PIN is set, pinUvAuthProtocol at key 3 and
/// pinUvAuthParam at key 4. Without a PIN they are not checked, but they must still parse.
#[test]
fn config_takes_pin_fields_at_their_ctap_keys() {
    let mut ca = Key::new(5);
    let mut authenticator = Key::new(6);
    configure(&mut ca, request(1)).unwrap();
    assert_eq!(provision_with(&mut authenticator, &mut ca, None, true, Some(AAGUID)).unwrap(), (false, true));
    let parameters = map(vec![
        (int(1), int(CONFIG_ENABLE_ENTERPRISE_ATTESTATION)),
        (int(3), int(2)),
        (int(4), Value::Bytes(vec![0; 32])),
    ]);
    authenticator.cbor(CTAP_CONFIG, &encode(&parameters)).unwrap();
}
