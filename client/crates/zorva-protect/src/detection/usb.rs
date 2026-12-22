//! Periodic USB device observation and policy reporting.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

use jiff::Timestamp;
use tokio::sync::watch;
use uuid::Uuid;
use zorva_core::protection::{AlertSeverity, EventKind, SecurityEvent};

use crate::store::Store;
use crate::usb::{UsbDecision, UsbDevice, UsbPolicy, scan_sysfs};

type DeviceInstance = (
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Vec<String>,
    bool,
);

fn device_instance(device: &UsbDevice) -> DeviceInstance {
    (
        device.location.clone(),
        device.vid.clone(),
        device.pid.clone(),
        device.serial.clone(),
        device.class.clone(),
        device.interface_classes.clone(),
        device.interface_classes_complete,
    )
}

/// Scans sysfs and records an event for each newly attached device.
pub async fn run_usb_monitor(
    store: Store,
    policy_updates: watch::Receiver<Option<zorva_core::protection::UsbPolicyStatus>>,
    sysfs_root: PathBuf,
    interval: Duration,
    shutdown: watch::Receiver<bool>,
) {
    #[cfg(target_os = "linux")]
    let hotplug = if sysfs_root == std::path::Path::new("/sys/bus/usb/devices") {
        super::usb_hotplug::start(shutdown.clone())
    } else {
        None
    };
    #[cfg(not(target_os = "linux"))]
    let hotplug = None;
    monitor(
        store,
        policy_updates,
        sysfs_root,
        interval,
        shutdown,
        hotplug,
    )
    .await;
}

async fn monitor(
    store: Store,
    mut policy_updates: watch::Receiver<Option<zorva_core::protection::UsbPolicyStatus>>,
    sysfs_root: PathBuf,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
    mut hotplug: Option<tokio::sync::mpsc::Receiver<()>>,
) {
    let mut known = BTreeSet::new();
    if policy_updates
        .borrow()
        .as_ref()
        .is_some_and(|policy| policy.valid_mode && !policy.mode.trim().eq_ignore_ascii_case("off"))
        && let Ok(devices) = scan_sysfs(&sysfs_root)
    {
        known.extend(devices.iter().map(device_instance));
    }
    let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            changed = policy_updates.changed() => {
                if changed.is_err() { break; }
                // Reevaluate connected devices after a policy update.
                known.clear();
            }
            _ = ticker.tick() => {}
            event = async {
                if let Some(receiver) = &mut hotplug { receiver.recv().await }
                else { std::future::pending().await }
            } => {
                if event.is_none() { hotplug = None; continue; }
                // Allow sysfs attributes and interfaces to settle; the bounded
                // channel coalesces bursts into at most one additional scan.
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        {
            let policy_info = policy_updates.borrow().as_ref().and_then(|status| {
                crate::usb::UsbMode::parse(&status.mode).map(|mode| {
                    (
                        UsbPolicy {
                            mode,
                            allowlist: status.allowlist.clone(),
                        },
                        status.enforcement_active,
                        status.enforcement_state,
                    )
                })
            });
            let Some((policy, enforcement_active, enforcement_state)) = policy_info else {
                continue;
            };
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
            record_observations(
                &store,
                &policy,
                enforcement_active,
                enforcement_state,
                &mut known,
                devices,
            );
        }
    }
}

fn enforcement_outcome_label(
    policy: &UsbPolicy,
    decision: UsbDecision,
    enforcement_active: bool,
    enforcement_state: zorva_core::protection::UsbEnforcementState,
) -> &'static str {
    use zorva_core::protection::UsbEnforcementState;
    if policy.mode == crate::usb::UsbMode::Audit || decision == UsbDecision::Observe {
        return "logged_only";
    }
    if decision == UsbDecision::Unknown {
        return match enforcement_state {
            UsbEnforcementState::Conflict => "conflict",
            UsbEnforcementState::Inactive => "logged_only",
            UsbEnforcementState::Active | UsbEnforcementState::Degraded => "degraded",
        };
    }
    if enforcement_active && enforcement_state == UsbEnforcementState::Active {
        "enforced"
    } else {
        match enforcement_state {
            UsbEnforcementState::Active => "enforced",
            UsbEnforcementState::Degraded => "degraded",
            UsbEnforcementState::Conflict => "conflict",
            UsbEnforcementState::Inactive => "logged_only",
        }
    }
}

fn record_observations(
    store: &Store,
    policy: &UsbPolicy,
    enforcement_active: bool,
    enforcement_state: zorva_core::protection::UsbEnforcementState,
    known: &mut BTreeSet<DeviceInstance>,
    devices: Vec<UsbDevice>,
) {
    let observed: BTreeSet<_> = devices.iter().map(device_instance).collect();
    let mut failed_updates = Vec::new();
    for device in devices {
        let identity = device.identity();
        let instance = device_instance(&device);
        if known.contains(&instance) {
            continue;
        }
        let details_updated = known.iter().any(|old| {
            old.0 == instance.0 && old.1 == instance.1 && old.2 == instance.2 && old.3 == instance.3
        });
        let decision = policy.evaluate(&device);
        let outcome =
            enforcement_outcome_label(policy, decision, enforcement_active, enforcement_state);
        tracing::info!(
            identity = %identity,
            decision = decision.as_str(),
            outcome,
            "USB device observed"
        );
        // USB serials come from the device. Escape control characters in the
        // human-readable event so they cannot alter terminal or log output.
        let serial = device
            .serial
            .as_deref()
            .unwrap_or("-")
            .escape_default()
            .to_string();
        let class = device.class.as_deref().unwrap_or("-");
        let event = SecurityEvent {
            network_src_ip: None,
            file_sha256: None,
            execution_outcome: None,
            id: Uuid::new_v4(),
            kind: EventKind::UsbDeviceAttached,
            mitre_techniques: zorva_core::protection::event_techniques(
                EventKind::UsbDeviceAttached,
            ),
            severity: if decision == UsbDecision::Block {
                AlertSeverity::High
            } else {
                AlertSeverity::Medium
            },
            summary: format!(
                "USB device {}: {identity} port {} serial {serial} class {class} interfaces {:?} complete {} decision {} outcome {outcome}",
                if details_updated {
                    "details updated"
                } else {
                    "attached"
                },
                device.location,
                device.interface_classes,
                device.interface_classes_complete,
                decision.as_str()
            ),
            target: identity,
            rule_name: Some(format!("usb.{}", policy.mode.as_str())),
            occurred_at: Timestamp::now(),
            process: None,
        };
        match store.insert_event(&event) {
            Ok(()) => {
                known.insert(instance);
            }
            Err(error) => {
                tracing::warn!(%error, "could not store a USB device event; will retry");
                if details_updated {
                    failed_updates.push(instance);
                }
            }
        }
    }
    known.retain(|instance| {
        observed.contains(instance)
            || failed_updates.iter().any(|failed| {
                instance.0 == failed.0
                    && instance.1 == failed.1
                    && instance.2 == failed.2
                    && instance.3 == failed.3
            })
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usb::UsbMode;

    fn observe_inactive(
        store: &Store,
        policy: &UsbPolicy,
        known: &mut BTreeSet<DeviceInstance>,
        devices: Vec<UsbDevice>,
    ) {
        record_observations(
            store,
            policy,
            false,
            zorva_core::protection::UsbEnforcementState::Inactive,
            known,
            devices,
        );
    }

    fn make_device(root: &std::path::Path, port: &str) {
        let dir = root.join(port);
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("idVendor"), "058f").unwrap();
        std::fs::write(dir.join("idProduct"), "6387").unwrap();
        std::fs::write(dir.join("serial"), "same-serial").unwrap();
    }

    #[test]
    fn event_text_escapes_device_serial_control_characters() {
        let store = Store::open_in_memory().unwrap();
        let policy = UsbPolicy {
            mode: UsbMode::Audit,
            allowlist: vec![],
        };
        let device = UsbDevice {
            location: "1-1".into(),
            vid: "1234".into(),
            pid: "5678".into(),
            serial: Some("unit\n\u{1b}[31m".into()),
            class: None,
            interface_classes: vec![],
            interface_classes_complete: false,
        };
        record_observations(
            &store,
            &policy,
            false,
            zorva_core::protection::UsbEnforcementState::Inactive,
            &mut BTreeSet::new(),
            vec![device],
        );
        let events = store.list_events(10).unwrap();
        assert_eq!(events.len(), 1);
        assert!(events[0].summary.contains(r"serial unit\n\u{1b}[31m"));
        assert!(events[0].summary.contains("outcome logged_only"));
        assert!(!events[0].summary.contains('\n'));
        assert!(!events[0].summary.contains('\u{1b}'));
    }

    #[test]
    fn reports_same_model_on_multiple_ports_reconnections_and_failed_writes() {
        let dir = std::env::temp_dir().join(format!("zorva-usb-monitor-{}", Uuid::new_v4()));
        let root = dir.join("sysfs");
        std::fs::create_dir_all(&root).unwrap();
        let database = dir.join("events.db");
        let store = Store::open(&database).unwrap();
        let conn = rusqlite::Connection::open(&database).unwrap();
        conn.execute_batch("CREATE TRIGGER fail_usb BEFORE INSERT ON events BEGIN SELECT RAISE(FAIL, 'test failure'); END;").unwrap();
        let policy = UsbPolicy {
            mode: UsbMode::ReadOnly,
            allowlist: vec![],
        };
        let mut known = BTreeSet::new();
        make_device(&root, "1-1");
        make_device(&root, "1-2");
        observe_inactive(&store, &policy, &mut known, scan_sysfs(&root).unwrap());
        assert_eq!(known.len(), 0);
        conn.execute_batch("DROP TRIGGER fail_usb;").unwrap();
        observe_inactive(&store, &policy, &mut known, scan_sysfs(&root).unwrap());
        let initial = store.list_events(10).unwrap();
        assert_eq!(initial.len(), 2);
        assert!(
            initial
                .iter()
                .all(|event| event.summary.contains("decision unknown"))
        );
        observe_inactive(&store, &policy, &mut known, scan_sysfs(&root).unwrap());
        assert_eq!(store.list_events(10).unwrap().len(), 2);
        let interface = root.join("1-2:1.0");
        std::fs::create_dir(&interface).unwrap();
        std::fs::write(interface.join("bInterfaceClass"), "08").unwrap();
        observe_inactive(&store, &policy, &mut known, scan_sysfs(&root).unwrap());
        let events = store.list_events(10).unwrap();
        assert_eq!(events.len(), 3);
        assert!(
            events
                .iter()
                .any(|event| event.summary.contains("details updated")
                    && event.summary.contains("08")
                    && event.summary.contains("decision read_only"))
        );
        std::fs::remove_dir_all(root.join("1-1")).unwrap();
        observe_inactive(&store, &policy, &mut known, scan_sysfs(&root).unwrap());
        make_device(&root, "1-1");
        observe_inactive(&store, &policy, &mut known, scan_sysfs(&root).unwrap());
        let events = store.list_events(10).unwrap();
        assert_eq!(events.len(), 4);
        assert!(
            events
                .iter()
                .any(|event| event.summary.contains("port 1-1"))
        );
        assert!(
            events
                .iter()
                .any(|event| event.summary.contains("port 1-2"))
        );
        drop(conn);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn retries_failed_detail_updates_without_reporting_a_new_attachment() {
        let dir = std::env::temp_dir().join(format!("zorva-usb-retry-{}", Uuid::new_v4()));
        let root = dir.join("sysfs");
        std::fs::create_dir_all(&root).unwrap();
        make_device(&root, "1-1");
        let database = dir.join("events.db");
        let store = Store::open(&database).unwrap();
        let conn = rusqlite::Connection::open(&database).unwrap();
        let policy = UsbPolicy {
            mode: UsbMode::ReadOnly,
            allowlist: vec![],
        };
        let mut known = BTreeSet::new();
        record_observations(
            &store,
            &policy,
            false,
            zorva_core::protection::UsbEnforcementState::Inactive,
            &mut known,
            scan_sysfs(&root).unwrap(),
        );
        let interface = root.join("1-1:1.0");
        std::fs::create_dir(&interface).unwrap();
        std::fs::write(interface.join("bInterfaceClass"), "08").unwrap();
        conn.execute_batch("CREATE TRIGGER fail_usb BEFORE INSERT ON events BEGIN SELECT RAISE(FAIL, 'test failure'); END;").unwrap();
        record_observations(
            &store,
            &policy,
            false,
            zorva_core::protection::UsbEnforcementState::Inactive,
            &mut known,
            scan_sysfs(&root).unwrap(),
        );
        assert_eq!(store.list_events(10).unwrap().len(), 1);
        conn.execute_batch("DROP TRIGGER fail_usb;").unwrap();
        record_observations(
            &store,
            &policy,
            false,
            zorva_core::protection::UsbEnforcementState::Inactive,
            &mut known,
            scan_sysfs(&root).unwrap(),
        );
        let events = store.list_events(10).unwrap();
        assert_eq!(events.len(), 2);
        assert!(
            events
                .iter()
                .any(|event| event.summary.contains("details updated")
                    && event.summary.contains("decision read_only"))
        );
        drop(conn);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reports_when_duplicate_class_interfaces_become_complete() {
        let root = std::env::temp_dir().join(format!("zorva-usb-complete-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        make_device(&root, "1-1");
        std::fs::write(root.join("1-1/bDeviceClass"), "00").unwrap();
        std::fs::write(root.join("1-1/bNumInterfaces"), "2").unwrap();
        let first = root.join("1-1:1.0");
        std::fs::create_dir(&first).unwrap();
        std::fs::write(first.join("bInterfaceClass"), "03").unwrap();
        let store = Store::open_in_memory().unwrap();
        let policy = UsbPolicy {
            mode: UsbMode::ReadOnly,
            allowlist: vec![],
        };
        let mut known = BTreeSet::new();
        record_observations(
            &store,
            &policy,
            false,
            zorva_core::protection::UsbEnforcementState::Inactive,
            &mut known,
            scan_sysfs(&root).unwrap(),
        );
        let second = root.join("1-1:1.1");
        std::fs::create_dir(&second).unwrap();
        std::fs::write(second.join("bInterfaceClass"), "03").unwrap();
        record_observations(
            &store,
            &policy,
            false,
            zorva_core::protection::UsbEnforcementState::Inactive,
            &mut known,
            scan_sysfs(&root).unwrap(),
        );
        let events = store.list_events(10).unwrap();
        assert_eq!(events.len(), 2);
        assert!(
            events
                .iter()
                .any(|event| event.summary.contains("complete false decision unknown"))
        );
        assert!(
            events
                .iter()
                .any(|event| event.summary.contains("complete true decision allow"))
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn hotplug_signal_scans_without_waiting_for_poll_interval() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open_in_memory().unwrap();
        let policy = zorva_core::protection::UsbPolicyStatus {
            mode: "audit".into(),
            valid_mode: true,
            allowlist: vec![],
            enforcement_active: false,
            enforcement_requested: false,
            enforcement_state: zorva_core::protection::UsbEnforcementState::Inactive,
            enforcement_note: None,
        };
        make_device(dir.path(), "1-1");
        let (policy_tx, policy_rx) = watch::channel(None);
        let (shutdown, shutdown_rx) = watch::channel(false);
        let (signal, hotplug) = tokio::sync::mpsc::channel(1);
        let task = tokio::spawn(monitor(
            store.clone(),
            policy_rx,
            dir.path().to_owned(),
            Duration::from_secs(3600),
            shutdown_rx,
            Some(hotplug),
        ));
        // A policy update triggers a scan before the long fallback interval.
        policy_tx.send_replace(Some(policy));
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if store
                    .list_events(10)
                    .unwrap()
                    .iter()
                    .any(|event| event.summary.contains("port 1-1"))
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        make_device(dir.path(), "1-2");
        signal.send(()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if store
                    .list_events(10)
                    .unwrap()
                    .iter()
                    .any(|event| event.summary.contains("port 1-2"))
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        shutdown.send(true).unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn changing_policy_reevaluates_connected_devices() {
        let dir = std::env::temp_dir().join(format!("zorva-usb-update-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        make_device(&dir, "1-1");
        let store = Store::open_in_memory().unwrap();
        let initial = zorva_core::protection::UsbPolicyStatus {
            mode: "audit".into(),
            valid_mode: true,
            allowlist: vec![],
            enforcement_active: false,
            enforcement_requested: false,
            enforcement_state: zorva_core::protection::UsbEnforcementState::Inactive,
            enforcement_note: None,
        };
        let (policy, receiver) = watch::channel(Some(initial));
        let (shutdown, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(run_usb_monitor(
            store.clone(),
            receiver,
            dir.clone(),
            Duration::from_millis(20),
            shutdown_rx,
        ));
        policy.send_replace(Some(zorva_core::protection::UsbPolicyStatus {
            mode: "allowlist".into(),
            valid_mode: true,
            allowlist: vec![],
            enforcement_active: true,
            enforcement_requested: true,
            enforcement_state: zorva_core::protection::UsbEnforcementState::Active,
            enforcement_note: None,
        }));
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if store.list_events(10).unwrap().iter().any(|event| {
                    event.summary.contains("decision block")
                        && event.summary.contains("outcome enforced")
                }) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        shutdown.send(true).unwrap();
        task.await.unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }
}
