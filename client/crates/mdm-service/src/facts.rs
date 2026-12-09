use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

/// Read-only probe interface for collecting workstation hardware, OS, and runtime facts.
pub trait FactsProbe: Send + Sync {
    /// Reads a DMI attribute file under `/sys/class/dmi/id/` (e.g., `sys_vendor`, `product_name`, `product_serial`).
    fn read_dmi(&self, key: &str) -> Option<String>;

    /// Reads `/proc/cpuinfo`.
    fn read_cpuinfo(&self) -> Option<String>;

    /// Reads `/proc/meminfo`.
    fn read_meminfo(&self) -> Option<String>;

    /// Reads `/proc/uptime`.
    fn read_uptime(&self) -> Option<String>;

    /// Reads battery `health/capacity/cycle_count` for the first `BAT*` power supply if present.
    fn read_battery_info(&self) -> Option<(Option<String>, Option<String>, Option<String>)>;

    /// Reads kernel release (`uname -r`) and architecture (`uname -m`).
    fn read_uname(&self) -> Option<(String, String)>;

    /// Returns `(total_bytes, available_bytes)` for a mount point via `df -B1 --output=size,avail <mount>`.
    fn read_disk_space(&self, mount_point: &str) -> Option<(u64, u64)>;

    /// Returns active `systemd-logind` session count.
    fn read_active_sessions(&self) -> Option<usize>;

    /// Returns failed `systemd` unit names.
    fn read_failed_units(&self) -> Vec<String>;
}

/// Real read-only system facts probe reading `/sys`, `/proc`, `uname`, `df`, `loginctl`, and `systemctl`.
#[derive(Debug, Default)]
pub struct SystemFactsProbe;

impl FactsProbe for SystemFactsProbe {
    fn read_dmi(&self, key: &str) -> Option<String> {
        let path = Path::new("/sys/class/dmi/id").join(key);
        fs::read_to_string(path)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }

    fn read_cpuinfo(&self) -> Option<String> {
        fs::read_to_string("/proc/cpuinfo").ok()
    }

    fn read_meminfo(&self) -> Option<String> {
        fs::read_to_string("/proc/meminfo").ok()
    }

    fn read_uptime(&self) -> Option<String> {
        fs::read_to_string("/proc/uptime").ok()
    }

    fn read_battery_info(&self) -> Option<(Option<String>, Option<String>, Option<String>)> {
        let entries = fs::read_dir("/sys/class/power_supply").ok()?;
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with("BAT") {
                let p = entry.path();
                let status = fs::read_to_string(p.join("status"))
                    .ok()
                    .map(|s| s.trim().to_owned());
                let capacity = fs::read_to_string(p.join("capacity"))
                    .ok()
                    .map(|s| s.trim().to_owned());
                let cycles = fs::read_to_string(p.join("cycle_count"))
                    .ok()
                    .map(|s| s.trim().to_owned());
                return Some((status, capacity, cycles));
            }
        }
        None
    }

    fn read_uname(&self) -> Option<(String, String)> {
        let rel = run_trimmed("uname", &["-r"])?;
        let arch = run_trimmed("uname", &["-m"])?;
        Some((rel, arch))
    }

    fn read_disk_space(&self, mount_point: &str) -> Option<(u64, u64)> {
        let out = run_trimmed("df", &["-B1", "--output=size,avail", mount_point])?;
        let line = out.lines().nth(1)?;
        let mut cols = line.split_whitespace();
        let total = cols.next()?.parse::<u64>().ok()?;
        let avail = cols.next()?.parse::<u64>().ok()?;
        Some((total, avail))
    }

    fn read_active_sessions(&self) -> Option<usize> {
        let out = run_trimmed("loginctl", &["list-sessions", "--no-legend"])?;
        Some(out.lines().filter(|l| !l.trim().is_empty()).count())
    }

    fn read_failed_units(&self) -> Vec<String> {
        let Some(out) = run_trimmed(
            "systemctl",
            &["list-units", "--state=failed", "--no-legend", "--plain"],
        ) else {
            return Vec::new();
        };
        out.lines()
            .filter_map(|line| line.split_whitespace().next())
            .map(ToOwned::to_owned)
            .collect()
    }
}

fn run_trimmed(bin: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(bin).args(args).output().ok()?;
    if output.status.success() {
        Some(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    } else {
        None
    }
}

/// Parses `telemetry.facts.categories` policy into an optional category allowlist.
///
/// Supported categories: `hardware`, `memory`, `storage`, `battery`, `kernel`, `runtime`.
#[must_use]
pub fn parse_fact_categories(policies: &BTreeMap<String, String>) -> Option<BTreeSet<String>> {
    policies.get("telemetry.facts.categories").map(|raw| {
        raw.split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect()
    })
}

/// Collects local PII-minimal hardware, OS, and runtime facts using [`SystemFactsProbe`].
#[must_use]
pub fn collect_local_facts(categories: Option<&BTreeSet<String>>) -> BTreeMap<String, String> {
    collect_facts(&SystemFactsProbe, categories)
}

/// Collects structured PII-minimal facts from `probe`.
#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "Collects DMI, CPU, memory, disk, battery, kernel, runtime, and applicability facts"
)]
pub fn collect_facts(
    probe: &dyn FactsProbe,
    categories: Option<&BTreeSet<String>>,
) -> BTreeMap<String, String> {
    let mut facts = BTreeMap::from([("agent".to_owned(), "mdm-serviced".to_owned())]);
    let enabled = |cat: &str| categories.is_none_or(|set| set.contains(cat));

    if enabled("hardware") {
        if let Some(vendor) = probe.read_dmi("sys_vendor") {
            facts.insert("hardware.vendor".to_owned(), vendor);
        }
        if let Some(model) = probe.read_dmi("product_name") {
            facts.insert("hardware.model".to_owned(), model);
        }
        if let Some(serial) = probe.read_dmi("product_serial") {
            facts.insert("hardware.serial".to_owned(), serial);
        }
        if let Some(cpuinfo) = probe.read_cpuinfo() {
            let (model, cores) = parse_cpuinfo(&cpuinfo);
            if let Some(m) = model {
                facts.insert("cpu.model".to_owned(), m);
            }
            if cores > 0 {
                facts.insert("cpu.cores".to_owned(), cores.to_string());
            }
        }
    }

    if enabled("memory")
        && let Some(meminfo) = probe.read_meminfo()
    {
        let (total_kib, avail_kib) = parse_meminfo_kib(&meminfo);
        if let Some(total) = total_kib {
            facts.insert("memory.total_kib".to_owned(), total.to_string());
        }
        if let Some(avail) = avail_kib {
            facts.insert("memory.available_kib".to_owned(), avail.to_string());
        }
    }

    if enabled("storage") {
        if let Some((total, avail)) = probe.read_disk_space("/") {
            facts.insert("disk.root.total_bytes".to_owned(), total.to_string());
            facts.insert("disk.root.available_bytes".to_owned(), avail.to_string());
        }
        if let Some((total, avail)) = probe.read_disk_space("/home") {
            facts.insert("disk.home.total_bytes".to_owned(), total.to_string());
            facts.insert("disk.home.available_bytes".to_owned(), avail.to_string());
        }
    }

    if enabled("battery")
        && let Some((status, capacity, cycles)) = probe.read_battery_info()
    {
        facts.insert("has_battery".to_owned(), "true".to_owned());
        if let Some(s) = status {
            facts.insert("battery.status".to_owned(), s);
        }
        if let Some(c) = capacity {
            facts.insert("battery.capacity_percent".to_owned(), c);
        }
        if let Some(cy) = cycles {
            facts.insert("battery.cycle_count".to_owned(), cy);
        }
    } else if enabled("battery") {
        facts.insert("has_battery".to_owned(), "false".to_owned());
    }

    // RFC-0002 check applicability facts
    let is_uefi = std::path::Path::new("/sys/firmware/efi").exists();
    facts.insert(
        "boot_mode".to_owned(),
        if is_uefi { "uefi" } else { "bios" }.to_owned(),
    );
    let is_vm = facts.get("hardware.vendor").is_some_and(|v| {
        let lower = v.to_ascii_lowercase();
        lower.contains("qemu")
            || lower.contains("kvm")
            || lower.contains("vmware")
            || lower.contains("virtualbox")
            || lower.contains("xen")
    });
    facts.insert(
        "virtualization".to_owned(),
        if is_vm { "vm" } else { "bare-metal" }.to_owned(),
    );
    facts.insert(
        "form_factor".to_owned(),
        if facts.get("has_battery").is_some_and(|b| b == "true") {
            "laptop"
        } else {
            "desktop"
        }
        .to_owned(),
    );

    if enabled("kernel")
        && let Some((release, arch)) = probe.read_uname()
    {
        facts.insert("kernel.release".to_owned(), release);
        facts.insert("arch".to_owned(), arch);
    }

    if enabled("runtime") {
        if let Some(uptime_raw) = probe.read_uptime()
            && let Some(secs) = uptime_raw
                .split_whitespace()
                .next()
                .and_then(|s| s.split('.').next())
        {
            facts.insert("runtime.uptime_seconds".to_owned(), secs.to_owned());
        }
        if let Some(sessions) = probe.read_active_sessions() {
            facts.insert("runtime.active_sessions".to_owned(), sessions.to_string());
        }
        let failed = probe.read_failed_units();
        facts.insert(
            "systemd.failed_units_count".to_owned(),
            failed.len().to_string(),
        );
        if !failed.is_empty() {
            facts.insert("systemd.failed_units".to_owned(), failed.join(","));
        }
    }

    facts
}

fn parse_cpuinfo(raw: &str) -> (Option<String>, usize) {
    let mut model = None;
    let mut cores = 0_usize;
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key == "processor" {
                cores = cores.saturating_add(1);
            } else if model.is_none() && (key == "model name" || key == "Model") {
                model = Some(val.to_owned());
            }
        }
    }
    (model, cores)
}

fn parse_meminfo_kib(raw: &str) -> (Option<u64>, Option<u64>) {
    let mut total = None;
    let mut avail = None;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok());
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok());
        }
    }
    (total, avail)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockFactsProbe {
        dmi: BTreeMap<&'static str, &'static str>,
        cpuinfo: Option<String>,
        meminfo: Option<String>,
        uptime: Option<String>,
        battery: Option<(Option<String>, Option<String>, Option<String>)>,
        uname: Option<(String, String)>,
        failed_units: Vec<String>,
    }

    impl FactsProbe for MockFactsProbe {
        fn read_dmi(&self, key: &str) -> Option<String> {
            self.dmi.get(key).map(|s| (*s).to_owned())
        }

        fn read_cpuinfo(&self) -> Option<String> {
            self.cpuinfo.clone()
        }

        fn read_meminfo(&self) -> Option<String> {
            self.meminfo.clone()
        }

        fn read_uptime(&self) -> Option<String> {
            self.uptime.clone()
        }

        fn read_battery_info(&self) -> Option<(Option<String>, Option<String>, Option<String>)> {
            self.battery.clone()
        }

        fn read_uname(&self) -> Option<(String, String)> {
            self.uname.clone()
        }

        fn read_disk_space(&self, _mount_point: &str) -> Option<(u64, u64)> {
            Some((100_000_000_000, 42_000_000_000))
        }

        fn read_active_sessions(&self) -> Option<usize> {
            Some(2)
        }

        fn read_failed_units(&self) -> Vec<String> {
            self.failed_units.clone()
        }
    }

    #[test]
    fn collects_structured_hardware_and_runtime_facts() {
        let probe = MockFactsProbe {
            dmi: BTreeMap::from([
                ("sys_vendor", "LENOVO"),
                ("product_name", "ThinkPad X1 Carbon Gen 12"),
                ("product_serial", "PF4XYZ12"),
            ]),
            cpuinfo: Some(
                "processor\t: 0\nmodel name\t: Intel(R) Core(TM) Ultra 7 155U\nprocessor\t: 1\n"
                    .to_owned(),
            ),
            meminfo: Some("MemTotal:       32768000 kB\nMemAvailable:   16384000 kB\n".to_owned()),
            uptime: Some("3661.42 14000.00".to_owned()),
            battery: Some((
                Some("Discharging".to_owned()),
                Some("84".to_owned()),
                Some("19".to_owned()),
            )),
            uname: Some(("7.2.1-300.fc45.x86_64".to_owned(), "x86_64".to_owned())),
            failed_units: vec!["cups.service".to_owned()],
        };

        let facts = collect_facts(&probe, None);
        assert_eq!(
            facts.get("hardware.vendor").map(String::as_str),
            Some("LENOVO")
        );
        assert_eq!(facts.get("cpu.cores").map(String::as_str), Some("2"));
        assert_eq!(
            facts.get("memory.total_kib").map(String::as_str),
            Some("32768000")
        );
        assert_eq!(
            facts.get("battery.capacity_percent").map(String::as_str),
            Some("84")
        );
        assert_eq!(
            facts.get("kernel.release").map(String::as_str),
            Some("7.2.1-300.fc45.x86_64")
        );
        assert_eq!(
            facts.get("systemd.failed_units").map(String::as_str),
            Some("cups.service")
        );
    }

    #[test]
    fn handles_missing_dmi_and_battery_in_vm_gracefully() {
        let probe = MockFactsProbe {
            dmi: BTreeMap::new(),
            cpuinfo: None,
            meminfo: None,
            uptime: None,
            battery: None,
            uname: Some(("7.2.1.fc45.aarch64".to_owned(), "aarch64".to_owned())),
            failed_units: Vec::new(),
        };
        let cats = BTreeSet::from(["kernel".to_owned(), "battery".to_owned()]);
        let facts = collect_facts(&probe, Some(&cats));
        assert_eq!(facts.get("arch").map(String::as_str), Some("aarch64"));
        assert!(!facts.contains_key("hardware.vendor"));
        assert!(!facts.contains_key("battery.capacity_percent"));
    }
}
