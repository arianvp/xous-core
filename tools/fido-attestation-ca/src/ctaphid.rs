//! CTAPHID (CTAP 2.1, 11.2) over Linux hidraw.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::PathBuf;

use fido_attestation::Result;

const PACKET_LEN: usize = 64;
const BROADCAST_CID: [u8; 4] = [0xFF; 4];
const CMD_INIT: u8 = 0x86;
const CMD_CBOR: u8 = 0x90;
const CMD_KEEPALIVE: u8 = 0xBB;
const CMD_ERROR: u8 = 0xBF;
/// The start of a report descriptor's FIDO usage page (0xF1D0).
const FIDO_USAGE_PAGE: [u8; 3] = [0x06, 0xD0, 0xF1];
/// The INFO command of the attestation CA of dabao-fido.
pub const CA_INFO: u8 = 0x60;

/// Something that answers CTAP2 commands, such as a [`Device`].
pub trait Ctap {
    /// Sends `command` with the CBOR `parameters`, and returns the CBOR of a successful response.
    fn cbor(&mut self, command: u8, parameters: &[u8]) -> Result<Vec<u8>>;
}

impl Ctap for Device {
    fn cbor(&mut self, command: u8, parameters: &[u8]) -> Result<Vec<u8>> {
        Device::cbor(self, command, parameters)
    }
}

/// The CBOR of a CTAP2 response that starts with a status byte, if the status is success.
pub fn status(response: Vec<u8>) -> Result<Vec<u8>> {
    match response.split_first() {
        Some((0, cbor)) => Ok(cbor.to_vec()),
        Some((&status, _)) => Err(format!("CTAP2 error {status:#04x} ({})", status_name(status)).into()),
        None => Err("empty CTAP2 response".into()),
    }
}

pub struct Device {
    file: File,
    cid: [u8; 4],
}

impl Device {
    /// Opens the authenticator `path`, or else the first FIDO device that is not a configured CA.
    pub fn open(path: Option<&str>) -> Result<Self> {
        if let Some(path) = path {
            return Device::at(PathBuf::from(path));
        }
        for (path, baochip) in fido_devices()? {
            let mut device = Device::at(path)?;
            if !baochip || device.ca_configured() != Some(true) {
                return Ok(device);
            }
        }
        Err("no authenticator found; pass --device /dev/hidrawN".into())
    }

    /// Opens the CA `path`, or else the one Baochip key that is a CA, configured or not as
    /// `configured` says. Only Baochip devices are asked, so that no other authenticator gets an
    /// unknown vendor command.
    pub fn open_ca(path: Option<&str>, configured: bool) -> Result<Self> {
        if let Some(path) = path {
            return Device::at(PathBuf::from(path));
        }
        let mut found = Vec::new();
        for (path, baochip) in fido_devices()? {
            if baochip {
                let mut device = Device::at(path.clone())?;
                if device.ca_configured() == Some(configured) {
                    found.push((path, device));
                }
            }
        }
        let state = if configured { "configured" } else { "unconfigured" };
        match found.len() {
            1 => Ok(found.pop().expect("one was found").1),
            0 => Err(format!("no {state} CA found; pass --ca-device /dev/hidrawN").into()),
            _ => {
                let paths: Vec<String> = found.iter().map(|(path, _)| path.display().to_string()).collect();
                Err(format!("several {state} CAs ({}); pass --ca-device", paths.join(", ")).into())
            }
        }
    }

    /// Whether this key is a configured CA, or `None` if it has no CA.
    fn ca_configured(&mut self) -> Option<bool> {
        let response = self.cbor(CA_INFO, &[]).ok()?;
        let info: ciborium::Value = ciborium::from_reader(&response[..]).ok()?;
        info.as_map()?
            .iter()
            .find(|(key, _)| key.as_integer() == Some(1.into()))
            .and_then(|(_, value)| value.as_bool())
    }

    fn at(path: PathBuf) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|e| format!("can't open {}: {e}", path.display()))?;
        let mut device = Device { file, cid: BROADCAST_CID };
        let mut nonce = [0; 8];
        getrandom::fill(&mut nonce)?;
        let response = device.transact(CMD_INIT, &nonce)?;
        if response.len() < 12 || response[..8] != nonce {
            return Err("bad CTAPHID_INIT response".into());
        }
        device.cid.copy_from_slice(&response[8..12]);
        Ok(device)
    }

    /// Sends the CTAP2 command `command` with the CBOR `parameters`, and returns the CBOR of
    /// its response.
    pub fn cbor(&mut self, command: u8, parameters: &[u8]) -> Result<Vec<u8>> {
        status(self.transact(CMD_CBOR, &[&[command][..], parameters].concat())?)
    }

    fn transact(&mut self, command: u8, payload: &[u8]) -> Result<Vec<u8>> {
        let len = u16::try_from(payload.len()).map_err(|_| "message too long")?;
        let mut packet = [0u8; PACKET_LEN];
        packet[..4].copy_from_slice(&self.cid);
        packet[4] = command;
        packet[5..7].copy_from_slice(&len.to_be_bytes());
        let first = payload.get(..payload.len().min(PACKET_LEN - 7)).unwrap_or_default();
        packet[7..7 + first.len()].copy_from_slice(first);
        self.write(&packet)?;
        let mut rest = &payload[first.len()..];
        let mut sequence = 0u8;
        while !rest.is_empty() {
            let chunk = &rest[..rest.len().min(PACKET_LEN - 5)];
            let mut packet = [0u8; PACKET_LEN];
            packet[..4].copy_from_slice(&self.cid);
            packet[4] = sequence;
            packet[5..5 + chunk.len()].copy_from_slice(chunk);
            self.write(&packet)?;
            rest = &rest[chunk.len()..];
            sequence += 1;
        }

        let mut prompted = false;
        loop {
            let packet = self.read()?;
            if packet[..4] != self.cid || packet[4] & 0x80 == 0 {
                continue;
            }
            match packet[4] {
                CMD_KEEPALIVE => {
                    // Status 2 is UPNEEDED.
                    if packet[7] == 2 && !prompted {
                        eprintln!("touch the authenticator");
                        prompted = true;
                    }
                    continue;
                }
                CMD_ERROR => return Err(format!("CTAPHID error {:#04x}", packet[7]).into()),
                response if response != command => {
                    return Err(format!("unexpected CTAPHID response {response:#04x}").into());
                }
                _ => {}
            }
            let len = u16::from_be_bytes([packet[5], packet[6]]) as usize;
            let mut response = packet[7..PACKET_LEN.min(7 + len)].to_vec();
            let mut sequence = 0u8;
            while response.len() < len {
                let packet = self.read()?;
                if packet[..4] != self.cid {
                    continue;
                }
                if packet[4] != sequence {
                    return Err("CTAPHID continuation packet out of sequence".into());
                }
                let take = (len - response.len()).min(PACKET_LEN - 5);
                response.extend_from_slice(&packet[5..5 + take]);
                sequence += 1;
            }
            return Ok(response);
        }
    }

    fn write(&mut self, packet: &[u8; PACKET_LEN]) -> Result<()> {
        // hidraw takes the report ID first, and FIDO devices have none.
        self.file.write_all(&[&[0][..], packet].concat())?;
        Ok(())
    }

    fn read(&mut self) -> Result<[u8; PACKET_LEN]> {
        let mut packet = [0u8; PACKET_LEN];
        let len = self.file.read(&mut packet)?;
        if len != PACKET_LEN {
            return Err(format!("short HID report of {len} bytes").into());
        }
        Ok(packet)
    }
}

/// The FIDO hidraw devices, and whether each is a Baochip.
fn fido_devices() -> Result<Vec<(PathBuf, bool)>> {
    let mut names: Vec<_> = fs::read_dir("/sys/class/hidraw")?.filter_map(|e| e.ok()).map(|e| e.file_name()).collect();
    names.sort();
    let mut devices = Vec::new();
    for name in names {
        let sys = PathBuf::from("/sys/class/hidraw").join(&name).join("device");
        let descriptor = fs::read(sys.join("report_descriptor")).unwrap_or_default();
        if descriptor.windows(3).any(|w| w == FIDO_USAGE_PAGE) {
            let uevent = fs::read_to_string(sys.join("uevent")).unwrap_or_default();
            let baochip = uevent.lines().any(|line| line.starts_with("HID_NAME=Baochip"));
            devices.push((PathBuf::from("/dev").join(name), baochip));
        }
    }
    Ok(devices)
}

fn status_name(status: u8) -> &'static str {
    match status {
        0x01 => "invalid command",
        0x02 => "invalid parameter",
        0x26 => "unsupported algorithm",
        0x27 => "operation denied",
        0x2B => "unsupported option",
        0x2D => "keepalive cancel",
        0x2E => "no credentials",
        0x2F => "user action timeout",
        0x31 => "PIN invalid",
        0x35 => "PIN not set",
        0x36 => "PIN required",
        0x3C => "user presence required",
        0x7F => "vendor internal error",
        _ => "see CTAP 2.1, 8.2",
    }
}
