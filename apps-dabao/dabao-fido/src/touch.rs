//! User presence from a capacitive touch pin.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arbitrary_int::u5;
use bio_lib::captouch::Captouch;

/// BIO pin 1 is PB1, header pin 29; dabao-console's `touch` command uses the same default.
const TOUCH_PIN: u8 = 1;
const POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Remembers when the pin was last touched.
#[derive(Clone)]
pub struct TouchSensor {
    last_touch: Arc<Mutex<Option<Instant>>>,
}

impl TouchSensor {
    /// Calibrates the pin and starts watching it. The pin must not be touched while this runs.
    pub fn start() -> Self {
        let sensor = TouchSensor { last_touch: Arc::new(Mutex::new(None)) };
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        std::thread::spawn({
            let last_touch = sensor.last_touch.clone();
            move || {
                let mut captouch =
                    Captouch::new(u5::new(TOUCH_PIN), None).expect("couldn't claim the touch pin");
                while let Err(e) = captouch.calibrate(None) {
                    log::warn!("touch pin calibration failed, retrying: {:?}", e);
                    std::thread::sleep(Duration::from_millis(100));
                }
                log::info!("touch pin calibrated, baseline {}", captouch.get_baseline());
                ready_tx.send(()).ok();
                let mut was_touched = false;
                loop {
                    let touched = captouch.is_touched();
                    if touched && !was_touched {
                        log::debug!("touch");
                        *last_touch.lock().unwrap() = Some(Instant::now());
                    }
                    was_touched = touched;
                    std::thread::sleep(POLL_INTERVAL);
                }
            }
        });
        ready_rx.recv().expect("touch pin thread died");
        sensor
    }

    /// Returns whether the pin was touched at or after `since`, and forgets that touch so it
    /// approves only one request.
    pub fn take_touch_since(&self, since: Instant) -> bool {
        let mut last_touch = self.last_touch.lock().unwrap();
        match *last_touch {
            Some(touch) if touch >= since => {
                *last_touch = None;
                true
            }
            _ => false,
        }
    }
}
