//! Paths that start a program again later.

use super::results::PersistenceKind;

/// Returns the mechanism that uses `path`, an absolute path in the guest.
#[must_use]
pub fn classify(path: &str) -> Option<PersistenceKind> {
    if path == "/etc/ld.so.preload" {
        return Some(PersistenceKind::Preload);
    }
    if let Some(name) = home_path(path) {
        return home_mechanism(name);
    }
    let starts = |prefixes: &[&str]| prefixes.iter().any(|prefix| path.starts_with(prefix));
    if starts(CRON) || matches!(path, "/etc/crontab" | "/etc/anacrontab") {
        Some(PersistenceKind::Cron)
    } else if starts(SYSTEMD) {
        Some(PersistenceKind::SystemdUnit)
    } else if starts(&["/etc/xdg/autostart/"]) {
        Some(PersistenceKind::Autostart)
    } else if starts(&["/etc/profile.d/"])
        || matches!(path, "/etc/profile" | "/etc/bashrc" | "/etc/environment")
    {
        Some(PersistenceKind::ShellProfile)
    } else {
        None
    }
}

const CRON: &[&str] = &[
    "/etc/cron.d/",
    "/etc/cron.hourly/",
    "/etc/cron.daily/",
    "/etc/cron.weekly/",
    "/etc/cron.monthly/",
    "/var/spool/cron/",
    "/var/spool/at/",
];
/// `systemd` also starts the files of the older init system.
const SYSTEMD: &[&str] = &[
    "/etc/systemd/system/",
    "/etc/systemd/user/",
    "/run/systemd/system/",
    "/usr/lib/systemd/system/",
    "/usr/lib/systemd/user/",
    "/usr/local/lib/systemd/",
    "/etc/init.d/",
    "/etc/rc.d/",
    "/etc/rc.local",
];
const SHELL_FILES: &[&str] = &[
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".profile",
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".zlogin",
    ".config/fish/config.fish",
];

/// Returns the part of the path below a home directory.
fn home_path(path: &str) -> Option<&str> {
    path.strip_prefix("/root/")
        .or_else(|| Some(path.strip_prefix("/home/")?.split_once('/')?.1))
}

fn home_mechanism(name: &str) -> Option<PersistenceKind> {
    if name.starts_with(".config/systemd/user/") || name.starts_with(".local/share/systemd/user/") {
        Some(PersistenceKind::SystemdUnit)
    } else if name.starts_with(".config/autostart/") {
        Some(PersistenceKind::Autostart)
    } else if matches!(name, ".ssh/authorized_keys" | ".ssh/authorized_keys2") {
        Some(PersistenceKind::SshKey)
    } else if SHELL_FILES.contains(&name) {
        Some(PersistenceKind::ShellProfile)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_mechanism_has_its_paths() {
        use PersistenceKind::{Autostart, Cron, Preload, ShellProfile, SshKey, SystemdUnit};
        for (path, kind) in [
            ("/etc/crontab", Some(Cron)),
            ("/etc/cron.d/job", Some(Cron)),
            ("/etc/cron.daily/job", Some(Cron)),
            ("/var/spool/cron/sample", Some(Cron)),
            ("/etc/systemd/system/x.service", Some(SystemdUnit)),
            (
                "/etc/systemd/system/timers.target.wants/x.timer",
                Some(SystemdUnit),
            ),
            ("/usr/lib/systemd/user/x.service", Some(SystemdUnit)),
            (
                "/home/sample/.config/systemd/user/x.timer",
                Some(SystemdUnit),
            ),
            ("/etc/init.d/x", Some(SystemdUnit)),
            ("/etc/rc.d/rc.local", Some(SystemdUnit)),
            ("/etc/xdg/autostart/x.desktop", Some(Autostart)),
            ("/home/sample/.config/autostart/x.desktop", Some(Autostart)),
            ("/root/.ssh/authorized_keys", Some(SshKey)),
            ("/home/sample/.ssh/authorized_keys", Some(SshKey)),
            ("/home/sample/.bashrc", Some(ShellProfile)),
            ("/etc/profile.d/x.sh", Some(ShellProfile)),
            ("/etc/ld.so.preload", Some(Preload)),
            ("/etc/hosts", None),
            ("/etc/cron.deny", None),
            ("/home/sample/.ssh/known_hosts", None),
            ("/home/sample/.config/app/autostart.json", None),
            ("/home/sample/project/etc/cron.d/x", None),
            ("/usr/bin/tool", None),
        ] {
            assert_eq!(classify(path), kind, "{path}");
        }
    }
}
