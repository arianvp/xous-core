//! Vendor commands of an attestation CA (`fido_attestation::authority`), which the environment
//! may run next to the authenticator. Parameters and responses are CBOR maps with integer keys:
//!
//! - INFO: {} → {1: configured, 2: [{1: index, 2: subject, 3: HSS public key, 4: next leaf}],
//!   3: leaves per tree, 4: what the environment reports about the CA}
//! - CONFIGURE: {1: country, 2: organization, 3: CA common name, 4: attestation common name,
//!   5: [AAGUID], 6: trees, 7: CA issuers URL (optional)} → as INFO. Needs user presence.
//! - ISSUE: {1: ML-DSA-44 public key, 2: AAGUID, 3: start of validity in Unix seconds} →
//!   {1: certificate, 2: tree, 3: leaf}
//! - NEW_BATCH: {1: AAGUID, 2: start of validity in Unix seconds} → as ISSUE, for a batch key
//!   that the CA generates and keeps
//! - DELIVER: {1: ML-KEM-768 encapsulation key, 2: batch certificate} →
//!   {1: ML-KEM ciphertext, 2: encrypted batch seed}
//!
//! Once configured, the CA signs for whoever sends these commands, so a configured CA must only
//! ever be connected to the host that provisions authenticators.

use super::data_formats::{
    extract_array, extract_byte_string, extract_map, extract_text_string, extract_unsigned,
    ok_or_missing,
};
use super::status_code::Ctap2StatusCode;
use super::{cbor_read, check_user_presence, Channel};
use crate::env::Env;
use cbor::{cbor_map_options, destructure_cbor_map};
use fido_attestation::authority::{CertificateAuthority, Config, Issued, Refusal, HEIGHT};
use fido_attestation::cert::Time;
use std::string::String;
use std::vec::Vec;

pub const INFO: u8 = 0x60;
pub const CONFIGURE: u8 = 0x61;
pub const ISSUE: u8 = 0x62;
pub const NEW_BATCH: u8 = 0x63;
pub const DELIVER: u8 = 0x64;

#[derive(Debug, PartialEq, Eq)]
pub enum CaCommand {
    Info,
    Configure(Config),
    Issue { public_key: Vec<u8>, aaguid: [u8; 16], not_before: u64 },
    NewBatch { aaguid: [u8; 16], not_before: u64 },
    Deliver { encapsulation_key: Vec<u8>, certificate: Vec<u8> },
}

fn aaguid(value: cbor::Value) -> Result<[u8; 16], Ctap2StatusCode> {
    extract_byte_string(value)?
        .try_into()
        .map_err(|_| Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)
}

impl CaCommand {
    /// Parses the command `command` with the CBOR `parameters`.
    pub fn parse(command: u8, parameters: &[u8]) -> Result<CaCommand, Ctap2StatusCode> {
        if command == INFO {
            return Ok(CaCommand::Info);
        }
        let parameters = extract_map(cbor_read(parameters)?)?;
        match command {
            CONFIGURE => {
                destructure_cbor_map! {
                    let {
                        0x01 => country,
                        0x02 => organization,
                        0x03 => ca_common_name,
                        0x04 => attestation_common_name,
                        0x05 => aaguids,
                        0x06 => trees,
                        0x07 => ca_issuers,
                    } = parameters;
                }
                let trees = extract_unsigned(ok_or_missing(trees)?)?;
                Ok(CaCommand::Configure(Config {
                    country: extract_text_string(ok_or_missing(country)?)?,
                    organization: extract_text_string(ok_or_missing(organization)?)?,
                    ca_common_name: extract_text_string(ok_or_missing(ca_common_name)?)?,
                    attestation_common_name: extract_text_string(ok_or_missing(
                        attestation_common_name,
                    )?)?,
                    ca_issuers: ca_issuers.map(extract_text_string).transpose()?,
                    aaguids: extract_array(ok_or_missing(aaguids)?)?
                        .into_iter()
                        .map(aaguid)
                        .collect::<Result<_, _>>()?,
                    trees: usize::try_from(trees)
                        .map_err(|_| Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)?,
                }))
            }
            ISSUE => {
                destructure_cbor_map! {
                    let {
                        0x01 => public_key,
                        0x02 => aaguid_value,
                        0x03 => not_before,
                    } = parameters;
                }
                Ok(CaCommand::Issue {
                    public_key: extract_byte_string(ok_or_missing(public_key)?)?,
                    aaguid: aaguid(ok_or_missing(aaguid_value)?)?,
                    not_before: extract_unsigned(ok_or_missing(not_before)?)?,
                })
            }
            NEW_BATCH => {
                destructure_cbor_map! {
                    let {
                        0x01 => aaguid_value,
                        0x02 => not_before,
                    } = parameters;
                }
                Ok(CaCommand::NewBatch {
                    aaguid: aaguid(ok_or_missing(aaguid_value)?)?,
                    not_before: extract_unsigned(ok_or_missing(not_before)?)?,
                })
            }
            DELIVER => {
                destructure_cbor_map! {
                    let {
                        0x01 => encapsulation_key,
                        0x02 => certificate,
                    } = parameters;
                }
                Ok(CaCommand::Deliver {
                    encapsulation_key: extract_byte_string(ok_or_missing(encapsulation_key)?)?,
                    certificate: extract_byte_string(ok_or_missing(certificate)?)?,
                })
            }
            _ => Err(Ctap2StatusCode::CTAP1_ERR_INVALID_COMMAND),
        }
    }
}

fn refused(command: &str, invalid: bool) -> impl Fn(Refusal) -> Ctap2StatusCode + '_ {
    move |refusal| {
        log::warn!("CA {command} refused: {refusal}");
        match refusal {
            Refusal::NotConfigured | Refusal::AlreadyConfigured => {
                Ctap2StatusCode::CTAP2_ERR_NOT_ALLOWED
            }
            Refusal::Failed(_) if invalid => Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER,
            Refusal::Failed(_) => Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR,
        }
    }
}

fn info(ca: &mut dyn CertificateAuthority, report: Option<String>) -> Result<cbor::Value, Ctap2StatusCode> {
    let trees = ca
        .trees()
        .map_err(refused("INFO", false))?
        .into_iter()
        .map(|tree| {
            cbor_map_options! {
                0x01 => tree.index as u64,
                0x02 => tree.subject,
                0x03 => tree.public_key,
                0x04 => tree.next_leaf as u64,
            }
        })
        .collect::<Vec<_>>();
    Ok(cbor_map_options! {
        0x01 => ca.is_configured(),
        0x02 => cbor::Value::Array(trees),
        0x03 => HEIGHT.leaves() as u64,
        0x04 => report,
    })
}

fn issued(issued: Issued) -> cbor::Value {
    cbor_map_options! {
        0x01 => issued.certificate,
        0x02 => issued.tree as u64,
        0x03 => issued.leaf as u64,
    }
}

/// Runs `command` on the environment's CA, and returns the CBOR of the response.
pub fn process(
    env: &mut impl Env,
    command: CaCommand,
    channel: Channel,
) -> Result<cbor::Value, Ctap2StatusCode> {
    if env.certificate_authority().is_none() {
        return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_COMMAND);
    }
    let report = env.certificate_authority_report();
    if let CaCommand::Configure(_) = command {
        #[cfg(feature = "xous")]
        check_user_presence(env, channel, Some(String::from("configure this key as an attestation CA")))?;
        #[cfg(not(feature = "xous"))]
        check_user_presence(env, channel)?;
    }
    let ca = env
        .certificate_authority()
        .ok_or(Ctap2StatusCode::CTAP1_ERR_INVALID_COMMAND)?;
    match command {
        CaCommand::Info => info(ca, report),
        CaCommand::Configure(config) => {
            log::info!("configuring the CA with {} trees", config.trees);
            let start = std::time::Instant::now();
            ca.configure(config).map_err(refused("CONFIGURE", true))?;
            log::info!("configured the CA in {} ms", start.elapsed().as_millis());
            info(ca, report)
        }
        CaCommand::Issue { public_key, aaguid, not_before } => {
            let start = std::time::Instant::now();
            let certificate = ca
                .issue(&public_key, aaguid, Time::from_unix(not_before))
                .map_err(refused("ISSUE", false))?;
            log::info!(
                "CA issued with leaf {} of tree {} in {} ms",
                certificate.leaf,
                certificate.tree,
                start.elapsed().as_millis()
            );
            Ok(issued(certificate))
        }
        CaCommand::NewBatch { aaguid, not_before } => {
            let start = std::time::Instant::now();
            let batch = ca
                .new_batch(aaguid, Time::from_unix(not_before))
                .map_err(refused("NEW_BATCH", false))?;
            log::info!(
                "CA certified a new batch key with leaf {} of tree {} in {} ms",
                batch.leaf,
                batch.tree,
                start.elapsed().as_millis()
            );
            Ok(issued(batch))
        }
        CaCommand::Deliver { encapsulation_key, certificate } => {
            let (ciphertext, wrapped) = ca
                .deliver(&encapsulation_key, &certificate)
                .map_err(refused("DELIVER", true))?;
            Ok(cbor_map_options! {
                0x01 => ciphertext,
                0x02 => wrapped,
            })
        }
    }
}
