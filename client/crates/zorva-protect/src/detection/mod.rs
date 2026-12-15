//! Runtime behavioral detection engines (process execution, lineage, ransomware canaries, and persistence auditing).

pub mod fim;
pub mod persistence;
pub mod process;
pub mod ransomware;
pub mod usb;
#[cfg(target_os = "linux")]
mod usb_hotplug;
