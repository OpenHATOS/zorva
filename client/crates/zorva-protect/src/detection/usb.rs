//! Periodic USB device observation and policy reporting.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

use jiff::Timestamp;
use tokio::sync::watch;
use uuid::Uuid;
use zorva_core::protection::{AlertSeverity, EventKind, SecurityEvent};

use crate::store::Store;
use crate::usb::{UsbDecision, UsbPolicy, scan_sysfs};

/// Scans sysfs and records an event for each newly attached device.
pub async fn run_usb_monitor(
    store: Store,
    policy: UsbPolicy,
    sysfs_root: PathBuf,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut known = BTreeSet::new();
    if let Ok(devices) = scan_sysfs(&sysfs_root) {
        known.extend(devices.into_iter().map(|device| device.identity()));
    }
    let mut ticker = tokio::time::interval(interval);
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = ticker.tick() => {
                let root = sysfs_root.clone();
                let scanned = tokio::task::spawn_blocking(move || scan_sysfs(&root)).await;
                let devices = match scanned {
                    Ok(Ok(devices)) => devices,
                    Ok(Err(error)) => {
                        tracing::warn!(%error, "could not read the USB device tree");
                        continue;
                    }
                    Err(error) => {
                        tracing::warn!(%error, "USB scan task failed");
                        continue;
                    }
                };
                for device in devices {
                    let identity = device.identity();
                    if !known.insert(identity.clone()) {
                        continue;
                    }
                    let decision = policy.evaluate(&device);
                    tracing::info!(identity = %identity, decision = decision.as_str(), "USB device observed");
                    let serial = device.serial.as_deref().unwrap_or("-");
                    let class = device.class.as_deref().unwrap_or("-");
                    let event = SecurityEvent {
                        id: Uuid::new_v4(),
                        kind: EventKind::UsbDeviceAttached,
                        mitre_techniques: zorva_core::protection::event_techniques(EventKind::UsbDeviceAttached),
                        severity: if decision == UsbDecision::Block {
                            AlertSeverity::High
                        } else {
                            AlertSeverity::Medium
                        },
                        summary: format!(
                            "USB device attached: {identity} serial {serial} class {class} decision {}",
                            decision.as_str()
                        ),
                        target: identity,
                        rule_name: Some(format!("usb.{}", policy.mode.as_str())),
                        occurred_at: Timestamp::now(),
                        process: None,
                    };
                    if let Err(error) = store.insert_event(&event) {
                        tracing::warn!(%error, "could not store a USB device event");
                    }
                }
            }
        }
    }
}
