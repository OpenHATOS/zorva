//! Process inventory for the local triage bundle.

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Writes one JSON object per process that still exists during collection.
/// Individual process files can disappear or become unreadable at any time.
pub(crate) fn write_processes(root: &Path, mut output: impl Write) -> io::Result<()> {
    for entry in fs::read_dir(root)? {
        let Ok(entry) = entry else { continue };
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let path = entry.path();
        let uid = fs::metadata(&path).ok().map(|metadata| metadata.uid());
        let parent_pid = fs::read_to_string(path.join("status"))
            .ok()
            .and_then(|status| {
                status.lines().find_map(|line| {
                    line.strip_prefix("PPid:")
                        .and_then(|value| value.trim().parse::<u32>().ok())
                })
            });
        let command = fs::read(path.join("cmdline")).ok().map(|bytes| {
            String::from_utf8_lossy(&bytes)
                .trim_end_matches('\0')
                .replace('\0', " ")
        });
        let executable = fs::read_link(path.join("exe"))
            .ok()
            .map(|path| path.to_string_lossy().into_owned());
        serde_json::to_writer(
            &mut output,
            &serde_json::json!({"pid": pid, "ppid": parent_pid, "uid": uid, "command": command, "executable": executable}),
        )?;
        output.write_all(b"\n")?;
    }
    Ok(())
}
