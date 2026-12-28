//! Certificate bundles as AIA caIssuers URLs serve them (RFC 5280, 4.2.2.1): a DER certificate,
//! or a certs-only CMS SignedData (RFC 5652), served as application/pkcs7-mime.

use fido_attestation::cert;
use fido_attestation::der;
use fido_attestation::Result;

const OID_SIGNED_DATA: &[u64] = &[1, 2, 840, 113549, 1, 7, 2];
const OID_DATA: &[u64] = &[1, 2, 840, 113549, 1, 7, 1];

/// A certs-only SignedData with `certificates`.
pub fn encode(certificates: &[Vec<u8>]) -> Vec<u8> {
    let mut sorted: Vec<&[u8]> = certificates.iter().map(Vec::as_slice).collect();
    sorted.sort();
    let signed_data = der::seq(&[
        &der::unsigned_integer(&[1]),
        &der::set(&[]),
        &der::seq(&[&der::oid(OID_DATA)]),
        &der::tlv(0xA0, &sorted.concat()),
        &der::set(&[]),
    ]);
    der::seq(&[&der::oid(OID_SIGNED_DATA), &der::explicit(0, &signed_data)])
}

/// The certificates of a SignedData, or a certificate.
pub fn decode(bundle: &[u8]) -> Result<Vec<Vec<u8>>> {
    let outer = der::expect(bundle, 0x30)?;
    let fields = der::parse_all(outer.content)?;
    if !fields.first().is_some_and(|oid| cert::is_oid(oid, OID_SIGNED_DATA)) {
        cert::Certificate::parse(bundle)?;
        return Ok(vec![bundle.to_vec()]);
    }
    let content = fields.get(1).filter(|field| field.tag == 0xA0).ok_or("a SignedData without content")?;
    let signed_data = der::parse_all(der::expect(content.content, 0x30)?.content)?;
    let Some(certificates) = signed_data.iter().find(|field| field.tag == 0xA0) else {
        return Ok(Vec::new());
    };
    Ok(der::parse_all(certificates.content)?.into_iter().map(|certificate| certificate.raw.to_vec()).collect())
}
