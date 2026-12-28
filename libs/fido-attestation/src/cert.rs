//! X.509 certificates for FIDO attestation: an ML-DSA-87 root (RFC 9881), HSS/LMS intermediates
//! (RFC 9708), and ML-DSA-44 attestation keys with the packed attestation profile (WebAuthn,
//! 8.2.1).

use sha2::{Digest, Sha256};

use crate::der::{self, Tlv};
use crate::Result;

pub const OID_HSS_LMS: &[u64] = &[1, 2, 840, 113549, 1, 9, 16, 3, 17];
pub const OID_ML_DSA_44: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 3, 17];
pub const OID_ML_DSA_87: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 3, 19];
const OID_COUNTRY: &[u64] = &[2, 5, 4, 6];
const OID_ORGANIZATION: &[u64] = &[2, 5, 4, 10];
const OID_ORGANIZATIONAL_UNIT: &[u64] = &[2, 5, 4, 11];
const OID_COMMON_NAME: &[u64] = &[2, 5, 4, 3];
const OID_BASIC_CONSTRAINTS: &[u64] = &[2, 5, 29, 19];
const OID_KEY_USAGE: &[u64] = &[2, 5, 29, 15];
const OID_SUBJECT_KEY_IDENTIFIER: &[u64] = &[2, 5, 29, 14];
const OID_AUTHORITY_KEY_IDENTIFIER: &[u64] = &[2, 5, 29, 35];
const OID_AUTHORITY_INFO_ACCESS: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 1, 1];
const OID_CA_ISSUERS: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 48, 2];
/// id-fido-gen-ce-aaguid, which WebAuthn requires in packed attestation certificates.
const OID_FIDO_AAGUID: &[u64] = &[1, 3, 6, 1, 4, 1, 45724, 1, 1, 4];

/// The organizational unit that WebAuthn requires in packed attestation certificates.
pub const ATTESTATION_OU: &str = "Authenticator Attestation";

pub struct Name {
    pub country: Option<String>,
    pub organization: Option<String>,
    pub organizational_unit: Option<String>,
    pub common_name: String,
}

impl Name {
    pub fn to_der(&self) -> Vec<u8> {
        let rdn = |oid: &[u64], value: Vec<u8>| der::set(&[&der::seq(&[&der::oid(oid), &value])]);
        let mut rdns = Vec::new();
        if let Some(country) = &self.country {
            rdns.push(rdn(OID_COUNTRY, der::printable_string(country)));
        }
        if let Some(organization) = &self.organization {
            rdns.push(rdn(OID_ORGANIZATION, der::utf8_string(organization)));
        }
        if let Some(unit) = &self.organizational_unit {
            rdns.push(rdn(OID_ORGANIZATIONAL_UNIT, der::utf8_string(unit)));
        }
        rdns.push(rdn(OID_COMMON_NAME, der::utf8_string(&self.common_name)));
        der::tlv(0x30, &rdns.concat())
    }
}

/// A UTC time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Time {
    pub year: u32,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
}

impl Time {
    /// The time `seconds` after 1970-01-01T00:00:00Z.
    pub fn from_unix(seconds: u64) -> Self {
        let (days, rest) = (seconds / 86_400, seconds % 86_400);
        // Converts days since 1970-01-01 to a Gregorian date (Howard Hinnant's civil_from_days).
        let z = days as i64 + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + era * 400 + i64::from(month <= 2);
        Time {
            year: year as u32,
            month: month as u32,
            day: day as u32,
            hour: (rest / 3600) as u32,
            minute: (rest / 60 % 60) as u32,
            second: (rest % 60) as u32,
        }
    }

    fn to_der(self) -> Vec<u8> {
        der::time(self.year, self.month, self.day, self.hour, self.minute, self.second)
    }
}

/// The end of validity of certificates that do not expire (RFC 5280, 4.1.2.5).
const NO_EXPIRATION: Time = Time { year: 9999, month: 12, day: 31, hour: 23, minute: 59, second: 59 };

pub fn algorithm_identifier(oid: &[u64]) -> Vec<u8> {
    der::seq(&[&der::oid(oid)])
}

pub fn subject_public_key_info(oid: &[u64], public_key: &[u8]) -> Vec<u8> {
    der::seq(&[&algorithm_identifier(oid), &der::bit_string(public_key)])
}

/// The key identifier of a public key: the leftmost 160 bits of the SHA-256 of its
/// subjectPublicKey (RFC 7093, method 1).
pub fn key_identifier(public_key: &[u8]) -> [u8; 20] {
    Sha256::digest(public_key)[..20].try_into().unwrap()
}

/// The HSS public key of a single LMS tree: u32str(1) || the LMS public key (RFC 9708, 4).
pub fn hss_public_key(lms_public_key: &[u8]) -> Vec<u8> {
    [&1u32.to_be_bytes()[..], lms_public_key].concat()
}

/// The HSS signature of a single LMS tree: u32str(0) || the LMS signature (RFC 9708, 2.1).
pub fn hss_signature(lms_signature: &[u8]) -> Vec<u8> {
    [&0u32.to_be_bytes()[..], lms_signature].concat()
}

fn extension(oid: &[u64], critical: bool, value: &[u8]) -> Vec<u8> {
    if critical {
        der::seq(&[&der::oid(oid), &der::boolean(true), &der::octet_string(value)])
    } else {
        der::seq(&[&der::oid(oid), &der::octet_string(value)])
    }
}

fn authority_key_identifier(identifier: &[u8; 20]) -> Vec<u8> {
    // keyIdentifier is [0] IMPLICIT OCTET STRING.
    extension(OID_AUTHORITY_KEY_IDENTIFIER, false, &der::seq(&[&der::tlv(0x80, identifier)]))
}

fn subject_key_identifier(identifier: &[u8; 20]) -> Vec<u8> {
    extension(OID_SUBJECT_KEY_IDENTIFIER, false, &der::octet_string(identifier))
}

/// keyCertSign and cRLSign.
fn ca_key_usage() -> Vec<u8> {
    extension(OID_KEY_USAGE, true, &der::tlv(0x03, &[0x01, 0x06]))
}

pub enum Profile {
    /// A self-signed root, with the key identifier of its key.
    Root { key_identifier: [u8; 20] },
    /// A CA that only signs attestation certificates (pathLenConstraint 0).
    Intermediate { key_identifier: [u8; 20], authority_key_identifier: [u8; 20] },
    /// An attestation key of authenticators with this AAGUID, whose issuer certificate is
    /// published at `ca_issuers`, if given.
    Attestation { aaguid: [u8; 16], authority_key_identifier: [u8; 20], ca_issuers: Option<String> },
}

fn extensions(profile: &Profile) -> Vec<u8> {
    let extensions = match profile {
        Profile::Root { key_identifier } => vec![
            extension(OID_BASIC_CONSTRAINTS, true, &der::seq(&[&der::boolean(true)])),
            ca_key_usage(),
            subject_key_identifier(key_identifier),
        ],
        Profile::Intermediate { key_identifier, authority_key_identifier: issuer } => vec![
            extension(
                OID_BASIC_CONSTRAINTS,
                true,
                &der::seq(&[&der::boolean(true), &der::unsigned_integer(&[0])]),
            ),
            ca_key_usage(),
            subject_key_identifier(key_identifier),
            authority_key_identifier(issuer),
        ],
        Profile::Attestation { aaguid, authority_key_identifier: issuer, ca_issuers } => {
            let mut extensions = vec![
                extension(OID_BASIC_CONSTRAINTS, true, &der::seq(&[])),
                extension(OID_FIDO_AAGUID, false, &der::octet_string(aaguid)),
                authority_key_identifier(issuer),
            ];
            if let Some(url) = ca_issuers {
                // uniformResourceIdentifier is [6] IMPLICIT IA5String.
                let access = der::seq(&[&der::oid(OID_CA_ISSUERS), &der::tlv(0x86, url.as_bytes())]);
                extensions.push(extension(OID_AUTHORITY_INFO_ACCESS, false, &der::seq(&[&access])));
            }
            extensions
        }
    };
    der::explicit(3, &der::tlv(0x30, &extensions.concat()))
}

/// What a certificate is about, apart from its issuer.
pub struct Request<'a> {
    pub serial: &'a [u8],
    /// The DER Name of the issuer.
    pub issuer: &'a [u8],
    pub subject: &'a [u8],
    pub subject_public_key_info: &'a [u8],
    pub not_before: Time,
    pub profile: Profile,
}

/// The DER of a TBSCertificate signed with `signature_algorithm`, which does not expire.
pub fn tbs_certificate(request: &Request, signature_algorithm: &[u64]) -> Vec<u8> {
    let validity = der::seq(&[&request.not_before.to_der(), &NO_EXPIRATION.to_der()]);
    der::seq(&[
        &der::explicit(0, &der::unsigned_integer(&[2])),
        &der::unsigned_integer(request.serial),
        &algorithm_identifier(signature_algorithm),
        request.issuer,
        &validity,
        request.subject,
        request.subject_public_key_info,
        &extensions(&request.profile),
    ])
}

pub fn certificate(tbs_certificate: &[u8], signature_algorithm: &[u64], signature: &[u8]) -> Vec<u8> {
    der::seq(&[tbs_certificate, &algorithm_identifier(signature_algorithm), &der::bit_string(signature)])
}

/// Makes a serial number positive and keeps it 16 bytes long.
pub fn serial_from_random(mut random: [u8; 16]) -> [u8; 16] {
    random[0] = (random[0] & 0x7F) | 0x40;
    random
}

pub struct Certificate<'a> {
    pub tbs_certificate: &'a [u8],
    pub signature_algorithm: Tlv<'a>,
    pub signature: &'a [u8],
    pub issuer: &'a [u8],
    pub subject: &'a [u8],
    pub public_key_algorithm: Tlv<'a>,
    pub public_key: &'a [u8],
    pub aaguid: Option<&'a [u8]>,
    pub subject_key_identifier: Option<&'a [u8]>,
    pub authority_key_identifier: Option<&'a [u8]>,
    pub ca_issuers: Option<&'a str>,
    /// Whether basicConstraints makes the subject a CA.
    pub ca: bool,
}

impl<'a> Certificate<'a> {
    pub fn parse(certificate: &'a [u8]) -> Result<Self> {
        let outer = der::parse_all(der::expect(certificate, 0x30)?.content)?;
        let [tbs, signature_algorithm, signature] = outer[..] else {
            return Err("a certificate is a sequence of three".into());
        };
        let fields = der::parse_all(der::expect(tbs.raw, 0x30)?.content)?;
        if fields.len() < 7 || fields[0].tag != 0xA0 {
            return Err("only X.509 v3 certificates are supported".into());
        }
        let spki = der::parse_all(der::expect(fields[6].raw, 0x30)?.content)?;
        let [public_key_algorithm, public_key] = spki[..] else {
            return Err("a subject public key info is a sequence of two".into());
        };
        let mut parsed = Certificate {
            tbs_certificate: tbs.raw,
            signature_algorithm: first(signature_algorithm.content)?,
            signature: bit_string_content(signature)?,
            issuer: fields[3].raw,
            subject: fields[5].raw,
            public_key_algorithm: first(public_key_algorithm.content)?,
            public_key: bit_string_content(public_key)?,
            aaguid: None,
            subject_key_identifier: None,
            authority_key_identifier: None,
            ca_issuers: None,
            ca: false,
        };
        let Some(extensions) = fields[7..].iter().find(|field| field.tag == 0xA3) else {
            return Ok(parsed);
        };
        for extension in der::parse_all(der::expect(extensions.content, 0x30)?.content)? {
            let parts = der::parse_all(extension.content)?;
            let (Some(oid), Some(value)) = (parts.first(), parts.last()) else {
                return Err("an extension is an OID and a value".into());
            };
            if value.tag != 0x04 {
                return Err("an extension value is an OCTET STRING".into());
            }
            let value = value.content;
            if is_oid(oid, OID_BASIC_CONSTRAINTS) {
                let fields = der::parse_all(der::expect(value, 0x30)?.content)?;
                parsed.ca = fields.first().is_some_and(|field| field.tag == 0x01 && field.content == [0xFF]);
            } else if is_oid(oid, OID_FIDO_AAGUID) {
                parsed.aaguid = Some(der::expect(value, 0x04)?.content);
            } else if is_oid(oid, OID_SUBJECT_KEY_IDENTIFIER) {
                parsed.subject_key_identifier = Some(der::expect(value, 0x04)?.content);
            } else if is_oid(oid, OID_AUTHORITY_KEY_IDENTIFIER) {
                let fields = der::parse_all(der::expect(value, 0x30)?.content)?;
                parsed.authority_key_identifier = fields.iter().find(|f| f.tag == 0x80).map(|f| f.content);
            } else if is_oid(oid, OID_AUTHORITY_INFO_ACCESS) {
                for access in der::parse_all(der::expect(value, 0x30)?.content)? {
                    if let [method, location] = der::parse_all(access.content)?[..] {
                        if is_oid(&method, OID_CA_ISSUERS) && location.tag == 0x86 {
                            parsed.ca_issuers = Some(std::str::from_utf8(location.content)?);
                        }
                    }
                }
            }
        }
        Ok(parsed)
    }

    /// The key identifier of the subject key, as given or else computed.
    pub fn key_identifier(&self) -> [u8; 20] {
        match self.subject_key_identifier.and_then(|identifier| identifier.try_into().ok()) {
            Some(identifier) => identifier,
            None => key_identifier(self.public_key),
        }
    }
}

fn first(content: &[u8]) -> Result<Tlv<'_>> {
    der::parse_all(content)?.into_iter().next().ok_or_else(|| "empty algorithm identifier".into())
}

fn bit_string_content<'a>(tlv: Tlv<'a>) -> Result<&'a [u8]> {
    match tlv.content.split_first() {
        Some((0, content)) if tlv.tag == 0x03 => Ok(content),
        _ => Err("expected a BIT STRING of whole bytes".into()),
    }
}

pub fn is_oid(tlv: &Tlv, oid: &[u64]) -> bool {
    tlv.raw == der::oid(oid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_unix_time() {
        assert_eq!(Time::from_unix(0), Time { year: 1970, month: 1, day: 1, hour: 0, minute: 0, second: 0 });
        assert_eq!(
            Time::from_unix(1_798_502_400 + 3661),
            Time { year: 2026, month: 12, day: 29, hour: 1, minute: 1, second: 1 }
        );
        assert_eq!(Time::from_unix(951_782_400), Time { year: 2000, month: 2, day: 29, hour: 0, minute: 0, second: 0 });
    }

    #[test]
    fn parses_what_it_builds() {
        let issuer = Name { country: None, organization: None, organizational_unit: None, common_name: "CA".into() };
        let subject = Name {
            country: Some("NL".into()),
            organization: Some("Vendor".into()),
            organizational_unit: Some(ATTESTATION_OU.into()),
            common_name: "Vendor FIDO Attestation".into(),
        };
        let request = Request {
            serial: &serial_from_random([0xFF; 16]),
            issuer: &issuer.to_der(),
            subject: &subject.to_der(),
            subject_public_key_info: &subject_public_key_info(OID_ML_DSA_44, &[7; 1312]),
            not_before: Time::from_unix(0),
            profile: Profile::Attestation {
                aaguid: [0x42; 16],
                authority_key_identifier: [0x11; 20],
                ca_issuers: Some("https://example.com/ca".into()),
            },
        };
        let tbs = tbs_certificate(&request, OID_HSS_LMS);
        let certificate = certificate(&tbs, OID_HSS_LMS, &[9; 100]);
        let parsed = Certificate::parse(&certificate).unwrap();
        assert_eq!(parsed.tbs_certificate, &tbs[..]);
        assert_eq!(parsed.signature, [9; 100]);
        assert_eq!(parsed.public_key, [7; 1312]);
        assert_eq!(parsed.issuer, &issuer.to_der()[..]);
        assert_eq!(parsed.aaguid, Some(&[0x42; 16][..]));
        assert_eq!(parsed.authority_key_identifier, Some(&[0x11; 20][..]));
        assert_eq!(parsed.ca_issuers, Some("https://example.com/ca"));
        assert!(is_oid(&parsed.signature_algorithm, OID_HSS_LMS));
        assert_eq!(parsed.key_identifier(), key_identifier(&[7; 1312]));
    }
}
