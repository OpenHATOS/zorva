//! In-process telemetry observations. These contain no captured host data.

use chrono::{DateTime, Utc};
use std::sync::{Mutex, atomic::AtomicBool};

#[derive(Default)]
pub(super) struct Observations {
    pub metrics_running: AtomicBool,
    pub logs_running: AtomicBool,
    pub delivery: Mutex<Delivery>,
    pub runtime_error: Mutex<Option<String>>,
    pub journal_error: Mutex<Option<String>>,
    pub driver: tokio::sync::Mutex<super::driver::DeliveryDriver>,
}

#[derive(Default)]
pub(super) struct Delivery {
    pub last_upload_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
}
