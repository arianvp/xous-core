//! A FIDO2 security key for dabao: CTAP2 and U2F over USB HID, with user presence from the touch
//! pad on BIO pin 1, and credentials in the keystore's application slots.

mod ca;
mod env;
#[cfg(feature = "bao1x")]
mod hash;
mod slot_store;
mod touch;

use std::time::Instant;

use opensk_core::ctap::hid::{CtapHid, CtapHidError, HidPacketIterator};
use opensk_core::ctap::main_hid::HidIterType;
use opensk_core::{Ctap, Transport};
use usb_bao1x::RawFidoReport;

use crate::env::DabaoEnv;

/// ML-DSA signing keeps its expanded key and intermediate values on the stack.
const CTAP_STACK_SIZE: usize = 512 * 1024;

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    log::info!("dabao-fido PID is {}", xous::process::id());

    // Mirrors the log to the USB serial port. Text typed into that port is sent to the keyboard
    // service, which this app does not read.
    std::thread::sleep(std::time::Duration::from_millis(500));
    usb_bao1x::UsbHid::new().serial_console_input_injection();

    let ctap_thread = std::thread::Builder::new()
        .stack_size(CTAP_STACK_SIZE)
        .spawn(run_ctap)
        .expect("couldn't spawn the CTAP thread");
    ctap_thread.join().ok();
    log::error!("the CTAP thread stopped");
    xous::terminate_process(1)
}

fn run_ctap() {
    let mut ctap = Ctap::new(DabaoEnv::new(), Instant::now());
    log::info!("ready");
    loop {
        let packet = match ctap.env().connection().endpoint.u2f_wait_incoming() {
            Ok(report) => report.packet,
            Err(e) => {
                log::warn!("couldn't receive a FIDO packet: {:?}", e);
                continue;
            }
        };
        ctap.update_timeouts(Instant::now());
        let replies = match ctap.process_hid_packet(&packet, Transport::MainHid, Instant::now()) {
            HidIterType::Ctap(replies) => replies,
            HidIterType::Vendor(message) => {
                HidPacketIterator::new(CtapHid::error_message(message.cid, CtapHidError::InvalidCmd))
                    .expect("an error message fits in one packet")
            }
        };
        for reply in replies {
            let mut report = RawFidoReport::default();
            report.packet.copy_from_slice(&reply);
            if let Err(e) = ctap.env().connection().endpoint.u2f_send(report) {
                log::error!("couldn't send a FIDO packet: {:?}", e);
            }
        }
    }
}
