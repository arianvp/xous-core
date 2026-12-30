//! An attestation CA for FIDO authenticators on dabao: LMS trees whose leaf indices are one-way
//! counters, which sign the ML-DSA-44 attestation certificates of authenticators.
//!
//! It speaks CTAPHID_CBOR with these commands, whose parameters and responses are CBOR maps
//! with integer keys:
//!
//! - INFO: {} → {1: configured, 2: [{1: index, 2: subject, 3: public key, 4: next leaf}],
//!   3: leaves per tree}
//! - CONFIGURE: {1: country, 2: organization, 3: CA common name, 4: attestation common name,
//!   5: [AAGUID], 6: trees, 7: CA issuers URL (optional)} → the response to INFO
//! - ISSUE: {1: ML-DSA-44 public key, 2: AAGUID, 3: start of validity in Unix seconds} →
//!   {1: certificate, 2: tree, 3: leaf}
//! - NEW_BATCH: {1: AAGUID, 2: start of validity in Unix seconds} → as ISSUE, for a batch key
//!   that the CA generates and keeps
//! - DELIVER: {1: ML-KEM-768 encapsulation key, 2: batch certificate} →
//!   {1: ML-KEM ciphertext, 2: encrypted batch seed}

mod hid;
mod platform;

use std::time::Instant;

use ciborium::Value;
use fido_attestation::authority::{Authority, Config, HEIGHT};
use fido_attestation::cert::Time;
use sha2::Sha256;
use usb_bao1x::RawFidoReport;

use crate::hid::Channels;
use crate::platform::DabaoPlatform;

const INFO: u8 = 0x60;
const CONFIGURE: u8 = 0x61;
const ISSUE: u8 = 0x62;
const NEW_BATCH: u8 = 0x63;
const DELIVER: u8 = 0x64;

const CTAP2_OK: u8 = 0x00;
const CTAP2_ERR_INVALID_COMMAND: u8 = 0x01;
const CTAP2_ERR_INVALID_PARAMETER: u8 = 0x02;
const CTAP2_ERR_NOT_ALLOWED: u8 = 0x30;
const CTAP2_ERR_VENDOR_INTERNAL: u8 = 0x7F;

/// Computing a tree keeps a few hash states on the stack; the tree itself is on the heap.
const STACK_SIZE: usize = 256 * 1024;

enum State {
    Unconfigured(DabaoPlatform),
    Configured(Authority<DabaoPlatform, Sha256>),
    /// Configuring failed partway, and the CA needs a restart to try again.
    Broken,
}

struct Failure(u8, String);

fn invalid(message: impl Into<String>) -> Failure {
    Failure(CTAP2_ERR_INVALID_PARAMETER, message.into())
}

fn internal(error: impl std::fmt::Display) -> Failure {
    Failure(CTAP2_ERR_VENDOR_INTERNAL, error.to_string())
}

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    log::info!("dabao-ca PID is {}", xous::process::id());

    std::thread::sleep(std::time::Duration::from_millis(500));
    usb_bao1x::UsbHid::new().serial_console_input_injection();

    let thread = std::thread::Builder::new().stack_size(STACK_SIZE).spawn(run).expect("couldn't spawn the CA thread");
    thread.join().ok();
    log::error!("the CA thread stopped");
    xous::terminate_process(1)
}

fn run() {
    let xns = xous_names::XousNames::new().unwrap();
    let mut state = match Authority::load(DabaoPlatform::new(&xns)) {
        Ok(Ok(authority)) => State::Configured(authority),
        Ok(Err(platform)) => State::Unconfigured(platform),
        Err(e) => {
            log::error!("couldn't load the CA: {e}");
            State::Broken
        }
    };
    let usb = usb_bao1x::UsbHid::new();
    let mut channels = Channels::default();
    log::info!("ready");
    loop {
        let packet = match usb.u2f_wait_incoming() {
            Ok(report) => report.packet,
            Err(e) => {
                log::warn!("couldn't receive a packet: {e:?}");
                continue;
            }
        };
        let replies = match channels.receive(&packet) {
            Ok(None) => continue,
            Ok(Some(message)) => {
                let response = handle(&mut state, &message.payload);
                hid::packets(message.cid, hid::CBOR, &response)
            }
            Err(replies) => replies,
        };
        for reply in replies {
            let mut report = RawFidoReport::default();
            report.packet.copy_from_slice(&reply);
            if let Err(e) = usb.u2f_send(report) {
                log::error!("couldn't send a packet: {e:?}");
            }
        }
    }
}

/// Answers a CTAPHID_CBOR message with a status byte and CBOR.
fn handle(state: &mut State, message: &[u8]) -> Vec<u8> {
    let Some((&command, parameters)) = message.split_first() else {
        return vec![CTAP2_ERR_INVALID_COMMAND];
    };
    let parameters: Value = if parameters.is_empty() {
        Value::Map(Vec::new())
    } else {
        match ciborium::from_reader(parameters) {
            Ok(value) => value,
            Err(_) => return vec![CTAP2_ERR_INVALID_PARAMETER],
        }
    };
    let result = match command {
        INFO => info(state),
        CONFIGURE => configure(state, &parameters),
        ISSUE => issue(state, &parameters),
        NEW_BATCH => new_batch(state, &parameters),
        DELIVER => deliver(state, &parameters),
        _ => Err(Failure(CTAP2_ERR_INVALID_COMMAND, format!("unknown command {command:#04x}"))),
    };
    match result {
        Ok(response) => {
            let mut encoded = vec![CTAP2_OK];
            ciborium::into_writer(&response, &mut encoded).expect("CBOR encodes into a Vec");
            encoded
        }
        Err(Failure(status, message)) => {
            log::warn!("command {command:#04x} failed: {message}");
            vec![status]
        }
    }
}

fn map(entries: Vec<(i64, Value)>) -> Value {
    Value::Map(entries.into_iter().map(|(key, value)| (Value::from(key), value)).collect())
}

fn get<'a>(parameters: &'a Value, key: i64) -> Option<&'a Value> {
    parameters.as_map()?.iter().find(|(k, _)| k.as_integer() == Some(key.into())).map(|(_, v)| v)
}

fn text(parameters: &Value, key: i64) -> Result<String, Failure> {
    get(parameters, key).and_then(Value::as_text).map(str::to_owned).ok_or_else(|| invalid(format!("parameter {key} must be text")))
}

fn bytes(parameters: &Value, key: i64) -> Result<&[u8], Failure> {
    get(parameters, key).and_then(Value::as_bytes).map(Vec::as_slice).ok_or_else(|| invalid(format!("parameter {key} must be bytes")))
}

fn unsigned(parameters: &Value, key: i64) -> Result<u64, Failure> {
    get(parameters, key)
        .and_then(Value::as_integer)
        .and_then(|value| u64::try_from(value).ok())
        .ok_or_else(|| invalid(format!("parameter {key} must be an unsigned integer")))
}

fn aaguid(value: &[u8]) -> Result<[u8; 16], Failure> {
    value.try_into().map_err(|_| invalid("an AAGUID is 16 bytes"))
}

fn info(state: &mut State) -> Result<Value, Failure> {
    let trees = match state {
        State::Configured(authority) => authority.trees().map_err(internal)?,
        _ => Vec::new(),
    };
    let trees = trees
        .into_iter()
        .map(|tree| {
            map(vec![
                (1, Value::from(tree.index as u64)),
                (2, Value::Bytes(tree.subject)),
                (3, Value::Bytes(tree.public_key)),
                (4, Value::from(tree.next_leaf)),
            ])
        })
        .collect();
    Ok(map(vec![
        (1, Value::Bool(matches!(state, State::Configured(_)))),
        (2, Value::Array(trees)),
        (3, Value::from(HEIGHT.leaves())),
    ]))
}

fn configure(state: &mut State, parameters: &Value) -> Result<Value, Failure> {
    let aaguids = get(parameters, 5)
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("parameter 5 must be an array of AAGUIDs"))?
        .iter()
        .map(|value| aaguid(value.as_bytes().map(Vec::as_slice).unwrap_or_default()))
        .collect::<Result<_, _>>()?;
    let ca_issuers = match get(parameters, 7) {
        Some(_) => Some(text(parameters, 7)?),
        None => None,
    };
    let config = Config {
        country: text(parameters, 1)?,
        organization: text(parameters, 2)?,
        ca_common_name: text(parameters, 3)?,
        attestation_common_name: text(parameters, 4)?,
        ca_issuers,
        aaguids,
        trees: unsigned(parameters, 6)? as usize,
    };
    let platform = match std::mem::replace(state, State::Broken) {
        State::Unconfigured(platform) => platform,
        configured => {
            *state = configured;
            return Err(Failure(CTAP2_ERR_NOT_ALLOWED, "this CA is already configured".into()));
        }
    };
    log::info!("configuring {} trees", config.trees);
    let start = Instant::now();
    let authority = Authority::configure(platform, config).map_err(internal)?;
    log::info!("configured in {} ms", start.elapsed().as_millis());
    *state = State::Configured(authority);
    info(state)
}

fn configured(state: &mut State) -> Result<&mut Authority<DabaoPlatform, Sha256>, Failure> {
    match state {
        State::Configured(authority) => Ok(authority),
        _ => Err(Failure(CTAP2_ERR_NOT_ALLOWED, "this CA is not configured".into())),
    }
}

fn issued(issued: fido_attestation::authority::Issued) -> Value {
    map(vec![
        (1, Value::Bytes(issued.certificate)),
        (2, Value::from(issued.tree as u64)),
        (3, Value::from(issued.leaf)),
    ])
}

fn new_batch(state: &mut State, parameters: &Value) -> Result<Value, Failure> {
    let authority = configured(state)?;
    let aaguid = aaguid(bytes(parameters, 1)?)?;
    let not_before = Time::from_unix(unsigned(parameters, 2)?);
    let batch = authority.new_batch(aaguid, not_before).map_err(internal)?;
    log::info!("new batch key, certified with leaf {} of tree {}", batch.leaf, batch.tree);
    Ok(issued(batch))
}

fn deliver(state: &mut State, parameters: &Value) -> Result<Value, Failure> {
    let authority = configured(state)?;
    let (ciphertext, wrapped) =
        authority.deliver(bytes(parameters, 1)?, bytes(parameters, 2)?).map_err(|e| invalid(e.to_string()))?;
    Ok(map(vec![(1, Value::Bytes(ciphertext)), (2, Value::Bytes(wrapped))]))
}

fn issue(state: &mut State, parameters: &Value) -> Result<Value, Failure> {
    let authority = configured(state)?;
    let public_key = bytes(parameters, 1)?;
    let aaguid = aaguid(bytes(parameters, 2)?)?;
    let not_before = Time::from_unix(unsigned(parameters, 3)?);
    let start = Instant::now();
    let certificate = authority.issue(public_key, aaguid, not_before).map_err(internal)?;
    log::info!(
        "issued with leaf {} of tree {} in {} ms",
        certificate.leaf,
        certificate.tree,
        start.elapsed().as_millis()
    );
    Ok(issued(certificate))
}
