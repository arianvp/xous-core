//! Parses and verifies a MakeCredential response with packed attestation (WebAuthn, 8.2).

use ciborium::Value;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::cbor::{get, get_text};
use fido_attestation::cert::{self, Certificate};
use fido_attestation::{lms, Result};

pub const ES256: i64 = -7;
pub const EDDSA: i64 = -8;
pub const ML_DSA_44: i64 = -48;
pub const ML_DSA_65: i64 = -49;

pub struct Registration {
    pub auth_data: Vec<u8>,
    pub alg: i64,
    pub signature: Vec<u8>,
    pub certificate: Option<Vec<u8>>,
    pub enterprise: bool,
}

pub fn parse_make_credential(cbor: &[u8]) -> Result<Registration> {
    let response: Value = ciborium::from_reader(cbor)?;
    let fmt = get_text(&response, 1).ok_or("no fmt")?;
    if fmt != "packed" {
        return Err(format!("unsupported attestation format {fmt:?}").into());
    }
    let auth_data = get(&response, 2).and_then(Value::as_bytes).ok_or("no authData")?.clone();
    let statement = get(&response, 3).and_then(Value::as_map).ok_or("no attStmt")?;
    let field = |name: &str| statement.iter().find(|(k, _)| k.as_text() == Some(name)).map(|(_, v)| v);
    let alg = field("alg").and_then(Value::as_integer).ok_or("no alg")?;
    let signature = field("sig").and_then(Value::as_bytes).ok_or("no sig")?.clone();
    let certificate = match field("x5c").and_then(Value::as_array) {
        Some(chain) => Some(chain.first().and_then(Value::as_bytes).ok_or("empty x5c")?.clone()),
        None => None,
    };
    let enterprise = get(&response, 4).and_then(Value::as_bool).unwrap_or(false);
    Ok(Registration { auth_data, alg: i128::from(alg) as i64, signature, certificate, enterprise })
}

pub struct AttestedCredential {
    pub aaguid: [u8; 16],
    pub alg: i64,
    pub public_key: Option<Vec<u8>>,
}

pub fn parse_auth_data(auth_data: &[u8], rp_id: &str) -> Result<AttestedCredential> {
    if auth_data.len() < 37 + 18 {
        return Err("authData too short".into());
    }
    if auth_data[..32] != Sha256::digest(rp_id.as_bytes())[..] {
        return Err("authData is for another RP ID".into());
    }
    let flags = auth_data[32];
    if flags & 0x40 == 0 {
        return Err("authData has no attested credential".into());
    }
    let aaguid: [u8; 16] = auth_data[37..53].try_into().unwrap();
    let id_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    let mut cose_key = auth_data.get(55 + id_len..).ok_or("authData too short")?;
    let cose_key: Value = ciborium::from_reader(&mut cose_key)?;
    let alg = get(&cose_key, 3).and_then(Value::as_integer).ok_or("COSE key without alg")?;
    let alg = i128::from(alg) as i64;
    let public_key = match alg {
        // AKP keys (draft-ietf-cose-dilithium) keep the public key under -1.
        ML_DSA_44 | ML_DSA_65 => Some(get(&cose_key, -1).and_then(Value::as_bytes).ok_or("no ML-DSA key")?.clone()),
        _ => None,
    };
    Ok(AttestedCredential { aaguid, alg, public_key })
}

pub fn verify_ml_dsa<P: MlDsaParams>(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    let public_key = EncodedVerifyingKey::<P>::try_from(public_key).map_err(|_| "bad ML-DSA public key length")?;
    let signature = EncodedSignature::<P>::try_from(signature).map_err(|_| "bad ML-DSA signature length")?;
    let signature = Signature::<P>::decode(&signature).ok_or("malformed ML-DSA signature")?;
    if VerifyingKey::<P>::decode(&public_key).verify_with_context(message, &[], &signature) {
        Ok(())
    } else {
        Err("invalid ML-DSA signature".into())
    }
}

#[derive(Debug)]
pub enum Attestation {
    SelfAttestation { verified: bool },
    Certified { enterprise: bool, issuer: String },
}

/// Verifies the attestation of `registration` and, if it carries a certificate, its chain: an LMS
/// intermediate among `intermediates` and an ML-DSA-87 root among `roots`, each found by the
/// authority key identifier of the certificate it signed.
pub fn verify(
    registration: &Registration,
    client_data_hash: &[u8; 32],
    rp_id: &str,
    roots: &[Vec<u8>],
    intermediates: &[Vec<u8>],
) -> Result<(AttestedCredential, Attestation)> {
    let credential = parse_auth_data(&registration.auth_data, rp_id)?;
    let signed = [&registration.auth_data[..], client_data_hash].concat();
    let Some(certificate) = &registration.certificate else {
        if registration.alg != credential.alg {
            return Err("self-attestation with another algorithm than the credential".into());
        }
        let verified = match (credential.alg, &credential.public_key) {
            (ML_DSA_44, Some(key)) => verify_ml_dsa::<MlDsa44>(key, &signed, &registration.signature).map(|_| true)?,
            (ML_DSA_65, Some(key)) => verify_ml_dsa::<MlDsa65>(key, &signed, &registration.signature).map(|_| true)?,
            _ => false,
        };
        return Ok((credential, Attestation::SelfAttestation { verified }));
    };
    if registration.alg != ML_DSA_44 {
        return Err(format!("attestation algorithm {} is not supported", registration.alg).into());
    }
    let parsed = Certificate::parse(certificate)?;
    if !cert::is_oid(&parsed.public_key_algorithm, cert::OID_ML_DSA_44) {
        return Err("the attestation certificate is not for an ML-DSA-44 key".into());
    }
    verify_ml_dsa::<MlDsa44>(parsed.public_key, &signed, &registration.signature)?;
    if parsed.aaguid.is_some_and(|aaguid| aaguid != credential.aaguid) {
        return Err("the AAGUID of the certificate is not the one of authData".into());
    }
    let intermediates = intermediates.iter().map(|c| Certificate::parse(c)).collect::<Result<Vec<_>>>()?;
    let intermediate = issuer(&parsed, &intermediates).ok_or_else(|| match parsed.ca_issuers {
        Some(url) => format!("the issuer is not among the intermediates; it is published at {url}"),
        None => "the issuer is not among the intermediates".to_owned(),
    })?;
    if !intermediate.ca || !cert::is_oid(&intermediate.public_key_algorithm, cert::OID_HSS_LMS) {
        return Err("the issuer is not an HSS/LMS CA".into());
    }
    if !cert::is_oid(&parsed.signature_algorithm, cert::OID_HSS_LMS) {
        return Err("the attestation certificate is not signed with HSS/LMS".into());
    }
    verify_hss(intermediate.public_key, parsed.tbs_certificate, parsed.signature)?;

    let roots = roots.iter().map(|c| Certificate::parse(c)).collect::<Result<Vec<_>>>()?;
    let root = issuer(intermediate, &roots).ok_or("the issuer of the intermediate is not among the --root certificates")?;
    if !root.ca || !cert::is_oid(&root.public_key_algorithm, cert::OID_ML_DSA_87) {
        return Err("the root is not an ML-DSA-87 CA".into());
    }
    if !cert::is_oid(&intermediate.signature_algorithm, cert::OID_ML_DSA_87) {
        return Err("the intermediate is not signed with ML-DSA-87".into());
    }
    verify_ml_dsa::<MlDsa87>(root.public_key, intermediate.tbs_certificate, intermediate.signature)
        .map_err(|e| format!("the intermediate: {e}"))?;
    let issuer = common_name(intermediate.subject).unwrap_or_default();
    Ok((credential, Attestation::Certified { enterprise: registration.enterprise, issuer }))
}

/// The certificate among `candidates` that issued `certificate`: the one whose key identifier is
/// its authority key identifier, or else whose subject is its issuer.
fn issuer<'a, 'b>(certificate: &Certificate, candidates: &'b [Certificate<'a>]) -> Option<&'b Certificate<'a>> {
    candidates.iter().find(|candidate| {
        candidate.subject == certificate.issuer
            && certificate.authority_key_identifier.is_none_or(|identifier| candidate.key_identifier()[..] == *identifier)
    })
}

/// Verifies an HSS signature of one level (RFC 9708).
pub fn verify_hss(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    let public_key = public_key.strip_prefix(&1u32.to_be_bytes()).ok_or("not an HSS key with one level")?;
    let signature = signature.strip_prefix(&0u32.to_be_bytes()).ok_or("not an HSS signature of one level")?;
    lms::verify::<Sha256>(public_key, message, signature)
}

/// The last common name in the DER Name `name`.
pub fn common_name(name: &[u8]) -> Option<String> {
    let rdns = fido_attestation::der::parse_all(fido_attestation::der::expect(name, 0x30).ok()?.content).ok()?;
    rdns.iter().rev().find_map(|rdn| {
        let attribute = fido_attestation::der::parse_all(rdn.content).ok()?.into_iter().next()?;
        let [oid, value] = fido_attestation::der::parse_all(attribute.content).ok()?[..] else { return None };
        cert::is_oid(&oid, &[2, 5, 4, 3]).then(|| String::from_utf8_lossy(value.content).into_owned())
    })
}
