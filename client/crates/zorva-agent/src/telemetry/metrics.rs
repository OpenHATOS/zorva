//! Host samples and conversion to OTLP metrics. This module does not schedule collection.

use opentelemetry_proto::tonic::{
    common::v1::{AnyValue, KeyValue, any_value},
    metrics::v1::{
        AggregationTemporality, Gauge, Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics, Sum,
        metric, number_data_point,
    },
    resource::v1::Resource,
};
use std::path::Path;
#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::time::Instant;
use std::time::{SystemTime, UNIX_EPOCH};

/// An isolated source of host statistics.
pub trait HostSource {
    /// Sample the current host state.
    fn sample(&mut self) -> HostSample;
}

/// Filesystem counters and labels.
#[derive(Debug, Clone)]
pub struct FsSample {
    pub device: String,
    pub mount: String,
    pub total: u64,
    /// Total free space, including blocks reserved for privileged users.
    pub free: u64,
    pub available: u64,
}
/// Cumulative network bytes and interface name.
#[derive(Debug, Clone)]
pub struct NetSample {
    pub name: String,
    pub received: u64,
    pub transmitted: u64,
}
/// Values observed at one instant.
#[derive(Debug, Clone)]
pub struct HostSample {
    /// CPU utilization is absent until two observations are far enough apart.
    pub cpu_utilization: Option<f64>,
    pub memory_total: u64,
    pub memory_used: u64,
    pub swap_total: u64,
    pub swap_used: u64,
    pub filesystems: Vec<FsSample>,
    pub load: [f64; 3],
    pub network: Vec<NetSample>,
    pub uptime_secs: u64,
    pub at: SystemTime,
}

/// Host sysinfo-backed source. The first CPU observation only primes the next one.
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub struct SysinfoSource {
    system: sysinfo::System,
    disks: sysinfo::Disks,
    networks: sysinfo::Networks,
    cpu_observed_at: Instant,
}
#[cfg(any(target_os = "linux", target_os = "windows"))]
impl Default for SysinfoSource {
    fn default() -> Self {
        let mut system = sysinfo::System::new();
        let disks = sysinfo::Disks::new_with_refreshed_list();
        let networks = sysinfo::Networks::new_with_refreshed_list();
        system.refresh_cpu_usage();
        Self {
            system,
            disks,
            networks,
            cpu_observed_at: Instant::now(),
        }
    }
}

/// Permit only real device mounts outside transient system paths.
#[must_use]
pub fn include_filesystem(device: &str, kind: &str, mount: &Path) -> bool {
    device.starts_with("/dev/")
        && !matches!(kind, "tmpfs" | "overlay" | "squashfs")
        && !["/proc", "/sys", "/run", "/var/lib/containers"]
            .iter()
            .any(|p| mount.starts_with(p))
}
/// Permit fixed local drives on Windows and exclude removable media or optical filesystems.
#[must_use]
pub fn include_windows_filesystem(mount: &str, kind: &str, removable: bool) -> bool {
    !mount.is_empty()
        && !removable
        && !matches!(kind.to_ascii_uppercase().as_str(), "CDFS" | "UDF" | "")
}
/// Exclude loopback and common container and tunnel interfaces.
#[must_use]
pub fn include_network_name(name: &str) -> bool {
    name != "lo"
        && !["zorva", "veth", "podman", "docker"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
}
/// Exclude loopback, VPN tunnel, and virtual switch interfaces on Windows.
#[must_use]
pub fn include_windows_network_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    !lower.is_empty()
        && ![
            "loopback",
            "zorva",
            "wintun",
            "wireguard",
            "vethernet",
            "teredo",
            "isatap",
            "6to4",
            "docker",
            "podman",
            "wsl",
        ]
        .iter()
        .any(|token| lower.contains(token))
}

// statvfs integer widths vary by platform.
#[cfg(target_os = "linux")]
fn to_u64<T: Into<u64>>(value: T) -> u64 {
    value.into()
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
impl SysinfoSource {
    fn sample_disks(&self) -> Vec<FsSample> {
        #[cfg(target_os = "linux")]
        {
            self.disks
                .list()
                .iter()
                .filter_map(|disk| {
                    let device = disk.name().to_string_lossy();
                    let kind = disk.file_system().to_string_lossy();
                    let mount = disk.mount_point();
                    if !include_filesystem(&device, &kind, mount) {
                        return None;
                    }
                    let info = nix::sys::statvfs::statvfs(mount).ok()?;
                    let block = to_u64(info.fragment_size());
                    Some(FsSample {
                        device: device.into_owned(),
                        mount: mount.to_string_lossy().into_owned(),
                        total: to_u64(info.blocks()).saturating_mul(block),
                        free: to_u64(info.blocks_free()).saturating_mul(block),
                        available: to_u64(info.blocks_available()).saturating_mul(block),
                    })
                })
                .collect()
        }
        #[cfg(target_os = "windows")]
        {
            self.disks
                .list()
                .iter()
                .filter_map(|disk| {
                    let mount = disk.mount_point().to_string_lossy();
                    let kind = disk.file_system().to_string_lossy();
                    if !include_windows_filesystem(&mount, &kind, disk.is_removable()) {
                        return None;
                    }
                    let total = disk.total_space();
                    if total == 0 {
                        return None;
                    }
                    let available = disk.available_space().min(total);
                    let device_name = disk.name().to_string_lossy();
                    let device = if device_name.is_empty() {
                        mount.clone().into_owned()
                    } else {
                        device_name.into_owned()
                    };
                    Some(FsSample {
                        device,
                        mount: mount.into_owned(),
                        total,
                        free: available,
                        available,
                    })
                })
                .collect()
        }
    }

    fn sample_networks(&self) -> Vec<NetSample> {
        #[cfg(target_os = "linux")]
        {
            self.networks
                .iter()
                .filter(|(name, _)| {
                    include_network_name(name)
                        && Path::new("/sys/class/net")
                            .join(name)
                            .join("device")
                            .exists()
                })
                .map(|(name, data)| NetSample {
                    name: name.clone(),
                    received: data.total_received(),
                    transmitted: data.total_transmitted(),
                })
                .collect()
        }
        #[cfg(target_os = "windows")]
        {
            self.networks
                .iter()
                .filter(|(name, _)| include_windows_network_name(name))
                .map(|(name, data)| NetSample {
                    name: name.clone(),
                    received: data.total_received(),
                    transmitted: data.total_transmitted(),
                })
                .collect()
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
impl HostSource for SysinfoSource {
    fn sample(&mut self) -> HostSample {
        let cpu_utilization =
            if self.cpu_observed_at.elapsed() >= sysinfo::MINIMUM_CPU_UPDATE_INTERVAL {
                self.system.refresh_cpu_usage();
                self.cpu_observed_at = Instant::now();
                let cpus = self.system.cpus();
                u32::try_from(cpus.len())
                    .ok()
                    .filter(|count| *count > 0)
                    .map(|count| {
                        cpus.iter()
                            .map(|cpu| f64::from(cpu.cpu_usage()))
                            .sum::<f64>()
                            / (f64::from(count) * 100.0)
                    })
            } else {
                None
            };
        self.system.refresh_memory();
        self.disks.refresh(true);
        self.networks.refresh(true);
        let load = sysinfo::System::load_average();
        HostSample {
            cpu_utilization,
            memory_total: self.system.total_memory(),
            memory_used: self.system.used_memory(),
            swap_total: self.system.total_swap(),
            swap_used: self.system.used_swap(),
            filesystems: self.sample_disks(),
            load: [load.one, load.five, load.fifteen],
            network: self.sample_networks(),
            uptime_secs: sysinfo::System::uptime(),
            at: SystemTime::now(),
        }
    }
}

fn attribute(key: &str, value: &str) -> KeyValue {
    KeyValue {
        key: key.into(),
        value: Some(AnyValue {
            value: Some(any_value::Value::StringValue(value.into())),
        }),
        ..Default::default()
    }
}
/// Construct the agent resource without server-assigned `zorva.*` attributes.
#[must_use]
pub fn agent_resource(hostname: &str, os_type: &str, os_version: &str, version: &str) -> Resource {
    Resource {
        attributes: vec![
            attribute("host.name", hostname),
            attribute("os.type", os_type),
            attribute("os.version", os_version),
            attribute("service.name", "zorva-agent"),
            attribute("service.version", version),
        ],
        ..Default::default()
    }
}
fn point(value: f64, at: u64, labels: Vec<KeyValue>) -> NumberDataPoint {
    NumberDataPoint {
        attributes: labels,
        time_unix_nano: at,
        value: Some(number_data_point::Value::AsDouble(value)),
        ..Default::default()
    }
}
fn gauge(name: &str, unit: &str, points: Vec<NumberDataPoint>) -> Metric {
    Metric {
        name: name.into(),
        unit: unit.into(),
        data: Some(metric::Data::Gauge(Gauge {
            data_points: points,
        })),
        ..Default::default()
    }
}
// Ratios are approximate by definition; integer counters remain integer-valued.
#[expect(
    clippy::cast_precision_loss,
    reason = "floating point fractions are approximate"
)]
fn ratio(value: u64, total: u64) -> Option<f64> {
    if total == 0 {
        None
    } else {
        Some(value as f64 / total as f64)
    }
}

// OTLP signed integers cannot represent values above i64::MAX. Omit them rather than wrap.
fn integer_point(value: u64, at: u64, labels: Vec<KeyValue>) -> Option<NumberDataPoint> {
    let value = i64::try_from(value).ok()?;
    Some(NumberDataPoint {
        attributes: labels,
        time_unix_nano: at,
        value: Some(number_data_point::Value::AsInt(value)),
        ..Default::default()
    })
}

fn memory_metrics(sample: &HostSample, at: u64) -> Vec<Metric> {
    let free = sample.memory_total.saturating_sub(sample.memory_used);
    let swap_free = sample.swap_total.saturating_sub(sample.swap_used);
    let memory = [(sample.memory_used, "used"), (free, "free")];
    let swap = [(sample.swap_used, "used"), (swap_free, "free")];
    vec![
        gauge(
            "system.memory.usage",
            "By",
            memory
                .iter()
                .filter_map(|(v, state)| {
                    integer_point(*v, at, vec![attribute("system.memory.state", state)])
                })
                .collect(),
        ),
        gauge(
            "system.memory.utilization",
            "1",
            memory
                .iter()
                .filter_map(|(v, state)| {
                    ratio(*v, sample.memory_total).map(|value| {
                        point(value, at, vec![attribute("system.memory.state", state)])
                    })
                })
                .collect(),
        ),
        gauge(
            "system.paging.usage",
            "By",
            swap.iter()
                .filter_map(|(v, state)| {
                    integer_point(*v, at, vec![attribute("system.paging.state", state)])
                })
                .collect(),
        ),
    ]
}

fn filesystem_metrics(sample: &HostSample, at: u64) -> Vec<Metric> {
    let mut usage = Vec::new();
    let mut utilization = Vec::new();
    for fs in &sample.filesystems {
        if fs.available > fs.free || fs.free > fs.total {
            continue;
        }
        let used = fs.total - fs.free;
        let labels = || {
            vec![
                attribute("system.device", &fs.device),
                attribute("system.filesystem.mountpoint", &fs.mount),
            ]
        };
        for (value, state) in [
            (used, "used"),
            (fs.available, "free"),
            (fs.free - fs.available, "reserved"),
        ] {
            let mut values = labels();
            values.push(attribute("system.filesystem.state", state));
            if let Some(entry) = integer_point(value, at, values) {
                usage.push(entry);
            }
        }
        if let Some(value) = ratio(used, fs.total) {
            utilization.push(point(value, at, labels()));
        }
    }
    vec![
        gauge("system.filesystem.usage", "By", usage),
        gauge("system.filesystem.utilization", "1", utilization),
    ]
}

fn network_metric(sample: &HostSample, at: u64) -> Metric {
    let mut net = Vec::new();
    for interface in &sample.network {
        for (direction, bytes) in [
            ("receive", interface.received),
            ("transmit", interface.transmitted),
        ] {
            let labels = vec![
                attribute("network.interface.name", &interface.name),
                attribute("network.io.direction", direction),
            ];
            if let Some(entry) = integer_point(bytes, at, labels) {
                // An interface can be reset or replaced after boot. Its counter
                // start is unknown, so do not invent a boot-time start.
                net.push(entry);
            }
        }
    }
    Metric {
        name: "system.network.io".into(),
        unit: "By".into(),
        data: Some(metric::Data::Sum(Sum {
            data_points: net,
            aggregation_temporality: AggregationTemporality::Cumulative as i32,
            is_monotonic: true,
        })),
        ..Default::default()
    }
}

/// Convert a host sample into OTLP metrics.
#[must_use]
pub fn to_resource_metrics(sample: &HostSample, resource: &Resource) -> ResourceMetrics {
    let at = sample
        .at
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
    let mut metrics = vec![gauge(
        "system.cpu.utilization",
        "1",
        sample
            .cpu_utilization
            .filter(|value| value.is_finite())
            .map(|value| point(value, at, vec![]))
            .into_iter()
            .collect(),
    )];
    metrics.extend(memory_metrics(sample, at));
    metrics.extend(filesystem_metrics(sample, at));
    for (name, value) in [
        "system.cpu.load_average.1m",
        "system.cpu.load_average.5m",
        "system.cpu.load_average.15m",
    ]
    .into_iter()
    .zip(sample.load)
    {
        metrics.push(gauge(name, "1", vec![point(value, at, vec![])]));
    }
    metrics.push(network_metric(sample, at));
    metrics.push(gauge(
        "system.uptime",
        "s",
        integer_point(sample.uptime_secs, at, vec![])
            .into_iter()
            .collect(),
    ));
    let mut resource = resource.clone();
    resource
        .attributes
        .retain(|item| !item.key.starts_with("zorva."));
    ResourceMetrics {
        resource: Some(resource),
        scope_metrics: vec![ScopeMetrics {
            metrics,
            ..Default::default()
        }],
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;
    use std::time::Duration;

    fn sample() -> HostSample {
        HostSample {
            cpu_utilization: Some(0.25),
            memory_total: 100,
            memory_used: 25,
            swap_total: 20,
            swap_used: 5,
            filesystems: vec![FsSample {
                device: "/dev/sda".into(),
                mount: "/".into(),
                total: 100,
                free: 50,
                available: 40,
            }],
            load: [1.0, 0.5, 0.25],
            network: vec![NetSample {
                name: "eth0".into(),
                received: 50,
                transmitted: 30,
            }],
            uptime_secs: 60,
            at: UNIX_EPOCH + Duration::from_secs(100),
        }
    }
    #[test]
    fn exports_expected_names_units_and_fractions() {
        let mut resource = agent_resource("host", "linux", "45", "1");
        resource
            .attributes
            .push(attribute("zorva.device.id", "forged"));
        let result = to_resource_metrics(&sample(), &resource);
        assert!(
            result
                .resource
                .as_ref()
                .unwrap()
                .attributes
                .iter()
                .all(|a| !a.key.starts_with("zorva."))
        );
        let metrics = &result.scope_metrics[0].metrics;
        let names: std::collections::BTreeSet<_> =
            metrics.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, zorva_core::METRIC_NAMES.iter().copied().collect());
        let get = |name: &str| metrics.iter().find(|m| m.name == name).unwrap();
        assert_eq!(get("system.memory.usage").unit, "By");
        assert_eq!(get("system.cpu.utilization").unit, "1");
        let Some(metric::Data::Gauge(fs)) = &get("system.filesystem.usage").data else {
            panic!("expected gauge")
        };
        assert_eq!(
            fs.data_points.iter().map(|p| p.value).collect::<Vec<_>>(),
            vec![
                Some(number_data_point::Value::AsInt(50)),
                Some(number_data_point::Value::AsInt(40)),
                Some(number_data_point::Value::AsInt(10)),
            ]
        );
        let Some(metric::Data::Gauge(g)) = &get("system.memory.utilization").data else {
            panic!("expected gauge")
        };
        assert_eq!(
            g.data_points[0].value,
            Some(number_data_point::Value::AsDouble(0.25))
        );
        let bytes = result.encode_to_vec();
        assert_eq!(ResourceMetrics::decode(bytes.as_slice()).unwrap(), result);
    }
    #[test]
    fn filters_virtual_filesystems_and_network_names() {
        assert!(include_filesystem("/dev/sda1", "ext4", Path::new("/")));
        for (device, kind, mount) in [
            ("tmpfs", "tmpfs", "/tmp"),
            ("overlay", "overlay", "/"),
            ("/dev/sda", "ext4", "/run/test"),
            ("/dev/loop0", "squashfs", "/mnt"),
        ] {
            assert!(!include_filesystem(device, kind, Path::new(mount)));
        }
        for name in ["lo", "veth123", "podman0", "docker0", "zorva0"] {
            assert!(!include_network_name(name));
        }
        assert!(include_network_name("eth0"));
    }

    #[test]
    fn network_counters_keep_integer_precision_without_inventing_start_time() {
        let mut host = sample();
        host.network[0].received = 9_007_199_254_740_993;
        host.network[0].transmitted = u64::MAX;
        let output = to_resource_metrics(&host, &agent_resource("host", "linux", "45", "1"));
        let metric = output.scope_metrics[0]
            .metrics
            .iter()
            .find(|m| m.name == "system.network.io")
            .unwrap();
        let Some(metric::Data::Sum(sum)) = &metric.data else {
            panic!("expected sum")
        };
        assert!(sum.is_monotonic);
        assert_eq!(sum.data_points.len(), 1);
        assert_eq!(
            sum.data_points[0].value,
            Some(number_data_point::Value::AsInt(9_007_199_254_740_993))
        );
        assert_eq!(sum.data_points[0].start_time_unix_nano, 0);
    }

    #[test]
    fn missing_cpu_and_zero_totals_do_not_become_zero_utilization() {
        let mut host = sample();
        host.cpu_utilization = None;
        host.memory_total = 0;
        host.memory_used = 0;
        host.filesystems[0].total = 0;
        host.filesystems[0].free = 0;
        host.filesystems[0].available = 0;
        let output = to_resource_metrics(&host, &agent_resource("host", "linux", "45", "1"));
        for name in [
            "system.cpu.utilization",
            "system.memory.utilization",
            "system.filesystem.utilization",
        ] {
            let metric = output.scope_metrics[0]
                .metrics
                .iter()
                .find(|m| m.name == name)
                .unwrap();
            let Some(metric::Data::Gauge(gauge)) = &metric.data else {
                panic!("expected gauge")
            };
            assert!(gauge.data_points.is_empty(), "{name}");
        }
    }

    #[test]
    fn windows_filesystem_and_network_filters_exclude_virtual_and_removable_entries() {
        assert!(include_windows_filesystem(r"C:\", "NTFS", false));
        assert!(!include_windows_filesystem(r"D:\", "NTFS", true));
        assert!(!include_windows_filesystem(r"E:\", "CDFS", false));
        assert!(!include_windows_filesystem("", "NTFS", false));

        assert!(include_windows_network_name("Ethernet"));
        assert!(include_windows_network_name("Wi-Fi"));
        assert!(!include_windows_network_name("Loopback Pseudo-Interface 1"));
        assert!(!include_windows_network_name("vEthernet (WSL)"));
        assert!(!include_windows_network_name("zorva-wg0"));
        assert!(!include_windows_network_name("Wintun Userspace Tunnel"));
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    #[test]
    #[expect(
        clippy::field_reassign_with_default,
        reason = "reset the observation clock after host enumeration"
    )]
    fn host_source_waits_for_valid_cpu_interval() {
        let mut source = SysinfoSource::default();
        source.cpu_observed_at = Instant::now();
        assert!(source.sample().cpu_utilization.is_none());
        std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL + Duration::from_millis(50));
        let observed = source.sample();
        let cpu = observed.cpu_utilization.expect("CPU observation");
        assert!((0.0..=1.0).contains(&cpu));
        assert!(observed.memory_total > 0);
        for fs in &observed.filesystems {
            assert!(fs.available <= fs.free && fs.free <= fs.total);
        }
        assert!(source.sample().cpu_utilization.is_none());
    }
}
