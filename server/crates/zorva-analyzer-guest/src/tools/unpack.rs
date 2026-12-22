//! Recursive unpacking of archives and installers with fixed limits.

use std::collections::VecDeque;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use super::filetype::{UNKNOWN_MIME, classify, mime_types};
use super::{DirLimit, ToolCommand, ToolContext, truncate};
use crate::results::{BinaryFormat, FileTypeResult, Limit, UnpackedFile};

/// Limits for all files of one sample.
#[derive(Debug, Clone, Copy)]
pub struct UnpackLimits {
    /// Maximum archive depth.
    pub max_depth: u32,
    /// Maximum total size.
    pub max_bytes: u64,
    /// Maximum number of files.
    pub max_files: u32,
}

/// An extracted file and its report entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedFile {
    /// Path in the guest.
    pub path: PathBuf,
    /// MIME type from `file`.
    pub mime: String,
    /// Report entry.
    pub record: UnpackedFile,
}

const CONTAINER_TYPES: &[&str] = &[
    "application/gzip",
    "application/java-archive",
    "application/vnd.android.package-archive",
    "application/vnd.debian.binary-package",
    "application/vnd.ms-cab-compressed",
    "application/vnd.ms-msi",
    "application/vnd.rar",
    "application/vnd.squashfs",
    "application/x-7z-compressed",
    "application/x-archive",
    "application/x-bzip2",
    "application/x-cpio",
    "application/x-debian-package",
    "application/x-gzip",
    "application/x-iso9660-image",
    "application/x-lz4",
    "application/x-lzma",
    "application/x-msi",
    "application/x-rar",
    "application/x-rpm",
    "application/x-squashfs",
    "application/x-tar",
    "application/x-xz",
    "application/x-zstd",
    "application/zip",
    "application/zstd",
];

/// The report of `unblob` has one entry for each file that it examined.
const MAX_REPORT_BYTES: u64 = 64 * 1024 * 1024;
/// The entropy check reads the file into memory.
const MAX_CLASSIFY_BYTES: u64 = 256 * 1024 * 1024;
/// Reports of `unblob` about links and attributes, which no tool examines.
const HARMLESS_REPORTS: &[&str] = &[
    "MaliciousSymlinkRemoved",
    "LinkExtractionProblem",
    "ExtendedAttributeExtractionProblem",
];

/// Returns `true` for an archive or package type.
#[must_use]
pub fn is_container(mime: &str) -> bool {
    CONTAINER_TYPES.contains(&mime)
}

/// Unpacks `sample` below `unpack_dir` until no archive or a limit remains.
///
/// Symbolic links and special files are deleted, so no later tool can follow a
/// link out of the directory.
pub fn unpack(
    context: &mut ToolContext<'_>,
    sample: &Path,
    file_type: Option<&FileTypeResult>,
    unpack_dir: &Path,
    limits: UnpackLimits,
) -> Vec<ExtractedFile> {
    if let Err(error) = std::fs::create_dir_all(unpack_dir) {
        context.error("unpack", &format!("cannot make the directory: {error}"));
        return Vec::new();
    }
    let mime = file_type.map_or(UNKNOWN_MIME, |value| value.mime.as_str());
    let format = file_type.map_or(BinaryFormat::Other, |value| value.format);
    let mut unpacker = Unpacker {
        root: unpack_dir,
        limits,
        files: Vec::new(),
        used_bytes: 0,
        next_dir: 0,
        full: false,
    };
    // An installer can hide an archive in an executable or in unknown data.
    let mut queue = VecDeque::new();
    if is_container(mime) || format != BinaryFormat::Other || mime == UNKNOWN_MIME {
        queue.push_back((sample.to_path_buf(), mime.to_owned(), format, 0));
    }
    while let Some((path, mime, format, depth)) = queue.pop_front() {
        if unpacker.full {
            break;
        }
        if depth >= limits.max_depth {
            context.limit(Limit::MaxDepth, &relative(&path, sample, unpack_dir));
            continue;
        }
        let first = unpacker.files.len();
        unpacker.extract(context, &path, &mime, format, depth + 1);
        for file in &unpacker.files[first..] {
            if is_container(&file.mime) {
                queue.push_back((
                    file.path.clone(),
                    file.mime.clone(),
                    BinaryFormat::Other,
                    depth + 1,
                ));
            }
        }
    }
    unpacker.files
}

/// Returns the report name of a file.
#[must_use]
pub fn relative(path: &Path, sample: &Path, unpack_dir: &Path) -> String {
    if path == sample {
        return "sample".to_owned();
    }
    let short = path.strip_prefix(unpack_dir).unwrap_or(path);
    truncate(&short.to_string_lossy())
}

struct Unpacker<'a> {
    root: &'a Path,
    limits: UnpackLimits,
    files: Vec<ExtractedFile>,
    used_bytes: u64,
    next_dir: u32,
    full: bool,
}

impl Unpacker<'_> {
    fn extract(
        &mut self,
        context: &mut ToolContext<'_>,
        source: &Path,
        mime: &str,
        format: BinaryFormat,
        depth: u32,
    ) {
        let errors = context.result.tool_errors.len();
        let limits = context.result.limits.len();
        let report = self.root.with_extension("report.json");
        for tool in unpackers(mime, format) {
            let dir = self.root.join(self.next_dir.to_string());
            self.next_dir += 1;
            if let Err(error) = std::fs::create_dir(&dir) {
                context.error(tool, &format!("cannot make the directory: {error}"));
                return;
            }
            // Other files do not have to be archives, so a failure is normal.
            let must_unpack =
                is_container(mime) || (format == BinaryFormat::Pe && *tool != "unblob");
            let accepted: &[i32] = if must_unpack { &[0] } else { &[0, 1, 2] };
            let command = unpack_command(tool, source, &dir, self.remaining_bytes(), &report)
                .dir_limit(self.dir_limit(source, &dir));
            let mut complete = context.run(&command, accepted).is_some();
            if complete
                && must_unpack
                && *tool == "unblob"
                && let Err(problem) = check_report(&report)
            {
                context.error(tool, &problem);
                complete = false;
            }
            let _ = std::fs::remove_file(&report);
            let found = match regular_files(&dir) {
                Ok(found) => found,
                Err(error) => {
                    context.error(tool, &format!("cannot read the extracted files: {error}"));
                    return;
                }
            };
            // A partial extraction is useful, but its error stays in the
            // result. A complete one corrects the failure of the first tool.
            if !found.is_empty() {
                if complete {
                    context.result.tool_errors.truncate(errors);
                    context.result.limits.truncate(limits);
                }
                self.add(context, source, tool, depth, found);
                return;
            }
        }
        if is_container(mime) {
            context.error("unpack", &format!("no tool could unpack {mime}"));
        }
    }

    /// Limit while the tool writes. `add` applies the exact limits later. The
    /// tool can write a temporary copy of its input, and directories count.
    fn dir_limit(&self, source: &Path, dir: &Path) -> DirLimit {
        let source_bytes = std::fs::metadata(source).map_or(0, |metadata| metadata.len());
        let files = u64::try_from(self.files.len()).unwrap_or(u64::MAX);
        let max_files = u64::from(self.limits.max_files).saturating_sub(files);
        DirLimit {
            dir: dir.to_path_buf(),
            max_bytes: self.remaining_bytes().saturating_add(source_bytes),
            max_files: max_files.saturating_mul(2).saturating_add(16),
        }
    }

    fn remaining_bytes(&self) -> u64 {
        self.limits.max_bytes.saturating_sub(self.used_bytes)
    }

    fn add(
        &mut self,
        context: &mut ToolContext<'_>,
        source: &Path,
        tool: &'static str,
        depth: u32,
        found: Vec<PathBuf>,
    ) {
        let source_hash = hash_file(source).ok().map(|(hash, _)| hash);
        let mut added = Vec::new();
        for path in found {
            let name = relative(&path, source, self.root);
            if self.full
                || u32::try_from(self.files.len()).unwrap_or(u32::MAX) >= self.limits.max_files
            {
                if !self.full {
                    context.limit(Limit::MaxFiles, &name);
                    self.full = true;
                }
                let _ = std::fs::remove_file(&path);
                continue;
            }
            // Read the size first, so a sparse file costs no time.
            let size = std::fs::symlink_metadata(&path).map_or(0, |metadata| metadata.len());
            if size > self.remaining_bytes() {
                context.limit(Limit::MaxBytes, &name);
                let _ = std::fs::remove_file(&path);
                continue;
            }
            let (sha256, size) = match hash_file(&path) {
                Ok(value) => value,
                Err(error) => {
                    context.error(tool, &format!("cannot read {name}: {error}"));
                    continue;
                }
            };
            // A tool can copy its input when it finds no archive.
            if source_hash.as_ref() == Some(&sha256) {
                let _ = std::fs::remove_file(&path);
                continue;
            }
            let packed = match is_packed(&path, size) {
                Ok(packed) => packed,
                Err(error) => {
                    context.error(tool, &format!("cannot read {name}: {error}"));
                    false
                }
            };
            self.used_bytes += size;
            added.push(self.files.len());
            self.files.push(ExtractedFile {
                path,
                mime: UNKNOWN_MIME.to_owned(),
                record: UnpackedFile {
                    path: name,
                    size,
                    sha256,
                    depth,
                    unpacker: tool.to_owned(),
                    packed,
                },
            });
        }
        let paths: Vec<&Path> = added
            .iter()
            .map(|index| self.files[*index].path.as_path())
            .collect();
        let types = mime_types(context, &paths);
        for (index, mime) in added.into_iter().zip(types) {
            if let Some(mime) = mime {
                self.files[index].mime = mime;
            }
        }
    }
}

/// Tools for a file type, in the order in which they are tried.
fn unpackers(mime: &str, format: BinaryFormat) -> &'static [&'static str] {
    match (mime, format) {
        // `7z` splits an ELF into sections, which are not useful files.
        (_, BinaryFormat::Elf) => &["unblob"],
        ("application/vnd.debian.binary-package" | "application/x-debian-package", _) => {
            &["unblob", "dpkg-deb"]
        }
        ("application/x-msi" | "application/vnd.ms-msi", _) => &["msiextract", "7z"],
        // `7z` reads the RPM payload directly, so `rpm2cpio` is not necessary.
        _ => &["unblob", "7z"],
    }
}

fn unpack_command(
    tool: &'static str,
    source: &Path,
    dir: &Path,
    max_file_bytes: u64,
    report: &Path,
) -> ToolCommand {
    // `prlimit` stops one large file. `Unpacker::dir_limit` stops many files.
    let command = ToolCommand::new("prlimit", &[])
        .label(tool)
        .arg(format!("--fsize={max_file_bytes}"));
    let command = match tool {
        // `unblob` deletes its log file first, so do not set `--log /dev/null`.
        "unblob" => ["unblob", "--depth", "1", "--randomness-depth", "0"]
            .into_iter()
            .chain(["--process-num", "1", "--extract-dir"])
            .fold(command, ToolCommand::arg)
            .arg(dir)
            .arg("--report")
            .arg(report),
        "dpkg-deb" => command
            .arg("dpkg-deb")
            .arg("--raw-extract")
            .arg(source)
            .arg(dir),
        "msiextract" => command.arg("msiextract").arg("--directory").arg(dir),
        _ => {
            let mut output = std::ffi::OsString::from("-o");
            output.push(dir);
            ["7z", "x", "-y", "-bd", "-p"]
                .into_iter()
                .fold(command, ToolCommand::arg)
                .arg(output)
                .arg("--")
        }
    };
    if tool == "dpkg-deb" {
        command
    } else {
        command.arg(source)
    }
}

/// Finds extraction problems in the report of `unblob`, which exits with 0 when
/// it extracted only a part of an archive.
fn check_report(path: &Path) -> Result<(), String> {
    let mut json = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(MAX_REPORT_BYTES).read_to_end(&mut json))
        .map_err(|error| format!("there is no report: {error}"))?;
    let tasks: Vec<ReportTask> =
        serde_json::from_slice(&json).map_err(|error| format!("invalid report: {error}"))?;
    let problem = tasks
        .iter()
        .flat_map(|task| &task.reports)
        // A failed search for an archive in the data is normal.
        .filter(|report| report.severity.is_some() && !report.kind.starts_with("Calculate"))
        .chain(
            tasks
                .iter()
                .flat_map(|task| &task.reports)
                .flat_map(|report| &report.extraction_reports),
        )
        .find(|report| !HARMLESS_REPORTS.contains(&report.kind.as_str()));
    match problem {
        Some(report) => Err(format!(
            "the extraction is not complete: {} {}",
            report.kind,
            report.reason.as_deref().unwrap_or_default()
        )),
        None => Ok(()),
    }
}

#[derive(Deserialize)]
struct ReportTask {
    reports: Vec<UnblobReport>,
}

#[derive(Deserialize)]
struct UnblobReport {
    #[serde(rename = "__typename__")]
    kind: String,
    severity: Option<String>,
    reason: Option<String>,
    #[serde(default)]
    extraction_reports: Vec<UnblobReport>,
}

/// Returns `true` for an ELF file with compressed or encrypted code.
fn is_packed(path: &Path, size: u64) -> std::io::Result<bool> {
    let mut magic = [0; 4];
    let mut file = std::fs::File::open(path)?;
    if !(4..=MAX_CLASSIFY_BYTES).contains(&size) {
        return Ok(false);
    }
    file.read_exact(&mut magic)?;
    Ok(magic == *b"\x7fELF" && classify(&std::fs::read(path)?).1)
}

/// Lists regular files in a fixed order and deletes links and special files.
fn regular_files(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                dirs.push(entry.path());
            } else if kind.is_file() {
                files.push(entry.path());
            } else {
                std::fs::remove_file(entry.path())?;
            }
        }
    }
    files.sort();
    Ok(files)
}

fn hash_file(path: &Path) -> std::io::Result<(String, u64)> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
        size += u64::try_from(count).unwrap_or(u64::MAX);
    }
    let mut hex = String::with_capacity(64);
    for byte in hasher.finalize() {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    Ok((hex, size))
}

#[cfg(test)]
mod tests {
    use super::super::ToolOutput;
    use super::super::test_support::{FakeRunner, TempDir, output};
    use super::*;
    use crate::results::StaticRunResult;

    const LIMITS: UnpackLimits = UnpackLimits {
        max_depth: 5,
        max_bytes: 1_000_000,
        max_files: 100,
    };

    fn gzip() -> FileTypeResult {
        FileTypeResult {
            mime: "application/gzip".to_owned(),
            format: BinaryFormat::Other,
            packed: false,
            program: false,
            appimage: false,
        }
    }

    /// Runs `unpack` with an extractor that calls `extract` with the output
    /// directory. A file with the extension `gz` is an archive.
    fn run(
        limits: UnpackLimits,
        extract: impl Fn(&Path) + 'static,
    ) -> (TempDir, Vec<ExtractedFile>, StaticRunResult) {
        let dir = TempDir::new();
        let sample = dir.0.join("sample");
        std::fs::write(&sample, b"outer archive").unwrap();
        let mut runner = FakeRunner::new(move |command| {
            if command.program == "file" {
                let types: Vec<&str> = command.args[3..]
                    .iter()
                    .map(|path| {
                        if Path::new(path)
                            .extension()
                            .is_some_and(|value| value == "gz")
                        {
                            "application/gzip"
                        } else {
                            "text/plain"
                        }
                    })
                    .collect();
                return Ok(output(0, &(types.join("\n") + "\n")));
            }
            let args = &command.args;
            let position = args.iter().position(|value| value == "--extract-dir");
            if let Some(position) = position {
                extract(Path::new(&args[position + 1]));
                std::fs::write(&args[position + 3], "[]").unwrap();
            }
            Ok(ToolOutput {
                code: Some(0),
                ..ToolOutput::default()
            })
        });
        let mut context = ToolContext {
            runner: &mut runner,
            result: StaticRunResult::default(),
        };
        let files = unpack(
            &mut context,
            &sample,
            Some(&gzip()),
            &dir.0.join("unpacked"),
            limits,
        );
        let result = context.result;
        (dir, files, result)
    }

    fn limit_kinds(result: &StaticRunResult) -> Vec<Limit> {
        result.limits.iter().map(|hit| hit.limit).collect()
    }

    #[test]
    fn a_nested_archive_stops_at_the_maximum_depth() {
        let (_dir, files, result) = run(LIMITS, |out| {
            // The name makes each level different from its source.
            std::fs::write(out.join("next.gz"), out.to_string_lossy().as_bytes()).unwrap();
        });
        assert_eq!(files.len(), 5);
        assert_eq!(files[4].record.depth, 5);
        assert_eq!(limit_kinds(&result), [Limit::MaxDepth]);
    }

    #[test]
    fn a_file_over_the_byte_limit_is_deleted() {
        let limits = UnpackLimits {
            max_bytes: 10,
            ..LIMITS
        };
        let (dir, files, result) = run(limits, |out| {
            std::fs::write(out.join("a"), b"12345678").unwrap();
            std::fs::write(out.join("b"), b"12345678").unwrap();
        });
        assert_eq!(files.len(), 1);
        assert_eq!(limit_kinds(&result), [Limit::MaxBytes]);
        assert!(!dir.0.join("unpacked/0/b").exists());
    }

    #[test]
    fn files_over_the_file_limit_are_deleted() {
        let limits = UnpackLimits {
            max_files: 2,
            ..LIMITS
        };
        let (dir, files, result) = run(limits, |out| {
            for name in ["a", "b", "c", "d"] {
                std::fs::write(out.join(name), name).unwrap();
            }
        });
        assert_eq!(files.len(), 2);
        assert_eq!(limit_kinds(&result), [Limit::MaxFiles]);
        assert!(!dir.0.join("unpacked/0/c").exists());
        assert!(!dir.0.join("unpacked/0/d").exists());
    }

    #[test]
    fn an_unpacker_has_a_limit_for_all_its_files() {
        let dir = TempDir::new();
        let sample = dir.0.join("sample");
        std::fs::write(&sample, b"outer archive").unwrap();
        let mut runner = FakeRunner::new(|_| {
            Ok(ToolOutput {
                dir_limit: Some(Limit::MaxBytes),
                ..ToolOutput::default()
            })
        });
        let mut context = ToolContext {
            runner: &mut runner,
            result: StaticRunResult::default(),
        };
        let root = dir.0.join("unpacked");
        unpack(&mut context, &sample, Some(&gzip()), &root, LIMITS);
        assert_eq!(limit_kinds(&context.result)[0], Limit::MaxBytes);
        let limit = runner.commands[0].dir_limit.as_ref().unwrap();
        assert_eq!(limit.dir, root.join("0"));
        assert!(limit.max_bytes >= LIMITS.max_bytes);
        assert!(limit.max_bytes <= LIMITS.max_bytes + 1000);
    }

    #[test]
    fn links_out_of_the_directory_are_deleted_and_not_followed() {
        let (dir, files, _) = run(LIMITS, |out| {
            std::os::unix::fs::symlink("/etc/passwd", out.join("file-link")).unwrap();
            std::os::unix::fs::symlink("/etc", out.join("dir-link")).unwrap();
            std::fs::write(out.join("real"), b"data").unwrap();
        });
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].record.path, "0/real");
        assert!(std::fs::symlink_metadata(dir.0.join("unpacked/0/file-link")).is_err());
        assert!(std::fs::symlink_metadata(dir.0.join("unpacked/0/dir-link")).is_err());
    }

    #[test]
    fn the_report_has_the_hash_and_the_tool() {
        let (_dir, files, _) = run(LIMITS, |out| {
            std::fs::write(out.join("a"), b"abc").unwrap();
        });
        assert_eq!(
            files[0].record,
            UnpackedFile {
                path: "0/a".to_owned(),
                size: 3,
                sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
                    .to_owned(),
                depth: 1,
                unpacker: "unblob".to_owned(),
                packed: false,
            }
        );
    }

    #[test]
    fn an_archive_that_no_tool_unpacks_is_an_error() {
        let (_dir, files, result) = run(LIMITS, |_| {});
        assert_eq!(files, []);
        assert_eq!(result.tool_errors[0].tool, "unpack");
    }

    #[test]
    fn a_failure_names_the_unpacker_and_not_its_wrapper() {
        let command = unpack_command(
            "unblob",
            Path::new("/a"),
            Path::new("/b"),
            10,
            Path::new("/c"),
        );
        let mut runner = FakeRunner::new(|_| Ok(output(127, "")));
        let mut context = ToolContext {
            runner: &mut runner,
            result: StaticRunResult::default(),
        };
        context.run(&command, &[0]);
        assert_eq!(context.result.tool_errors[0].tool, "unblob");
    }

    #[test]
    fn a_copy_of_the_input_is_not_a_result() {
        let (_dir, files, _) = run(LIMITS, |out| {
            std::fs::write(out.join("copy.gz"), b"outer archive").unwrap();
        });
        assert_eq!(files, []);
    }

    /// Unpacks with `unblob` and `7z` programs that give fixed results. Each
    /// value has the exit code, the report of `unblob` and the extracted files.
    fn with_tools(
        file_type: &FileTypeResult,
        unblob: (i32, &'static str, &'static [&'static str]),
        seven_zip: (i32, &'static [&'static str]),
    ) -> StaticRunResult {
        let dir = TempDir::new();
        let sample = dir.0.join("sample");
        std::fs::write(&sample, b"outer archive").unwrap();
        let write = |out: &Path, files: &[&str]| {
            for name in files {
                std::fs::write(out.join(name), name).unwrap();
            }
        };
        let mut runner = FakeRunner::new(move |command| {
            let after = |name: &str| {
                let position = command.args.iter().position(|value| value == name)?;
                Some(PathBuf::from(&command.args[position + 1]))
            };
            match command.label {
                "unblob" => {
                    write(&after("--extract-dir").unwrap(), unblob.2);
                    if let Some(report) = after("--report") {
                        std::fs::write(report, unblob.1).unwrap();
                    }
                    Ok(output(unblob.0, ""))
                }
                "7z" => {
                    let out = command
                        .args
                        .iter()
                        .find_map(|value| value.to_str()?.strip_prefix("-o"));
                    write(Path::new(out.unwrap()), seven_zip.1);
                    Ok(output(seven_zip.0, ""))
                }
                _ => Ok(output(
                    0,
                    &"text/plain\n".repeat(command.args.len().saturating_sub(3)),
                )),
            }
        });
        let mut context = ToolContext {
            runner: &mut runner,
            result: StaticRunResult::default(),
        };
        let root = dir.0.join("unpacked");
        unpack(&mut context, &sample, Some(file_type), &root, LIMITS);
        assert!(!dir.0.join("unpacked.report.json").exists());
        context.result
    }

    const COMPLETE: &str = r#"[{"reports":[{"__typename__":"ChunkReport","extraction_reports":[{"severity":"WARNING","__typename__":"MaliciousSymlinkRemoved"}]},{"severity":"ERROR","__typename__":"CalculateChunkExceptionReport"}]}]"#;
    const DAMAGED: &str = r#"[{"reports":[{"__typename__":"ChunkReport","extraction_reports":[{"severity":"WARNING","exit_code":2,"__typename__":"ExtractCommandFailedReport"}]}]}]"#;
    const SKIPPED: &str = r#"[{"reports":[{"__typename__":"ChunkReport","extraction_reports":[{"reason":"Encrypted file is not extracted.","__typename__":"ExtractionSkippedReport"}]}]}]"#;

    #[test]
    fn a_partial_extraction_is_an_error() {
        let cases: [(_, _, &[&str]); 7] = [
            ((0, COMPLETE, &["a"][..]), (0, &[][..]), &[]),
            ((0, DAMAGED, &["a"]), (0, &[]), &["unblob"]),
            ((0, "not JSON", &["a"]), (0, &[]), &["unblob"]),
            ((1, COMPLETE, &["a"]), (0, &[]), &["unblob"]),
            // An encrypted ZIP: `7z` makes an empty file.
            ((0, SKIPPED, &[]), (2, &["a"]), &["unblob", "7z"]),
            // `7z` corrects a failure of `unblob`.
            ((0, DAMAGED, &[]), (0, &["a"]), &[]),
            ((0, "[]", &[]), (0, &["a"]), &[]),
        ];
        for (unblob, seven_zip, expected) in cases {
            let result = with_tools(&gzip(), unblob, seven_zip);
            let tools: Vec<&str> = result.tool_errors.iter().map(|e| e.tool.as_str()).collect();
            assert_eq!(tools, expected, "{unblob:?} {seven_zip:?}");
        }
    }

    #[test]
    fn data_in_an_executable_does_not_have_to_be_an_archive() {
        let elf = FileTypeResult {
            mime: "application/x-executable".to_owned(),
            format: BinaryFormat::Elf,
            packed: false,
            program: false,
            appimage: false,
        };
        let result = with_tools(&elf, (0, DAMAGED, &[]), (0, &[]));
        assert_eq!(result.tool_errors, []);
    }

    #[test]
    fn a_packed_program_in_an_archive_is_found() {
        let (_dir, files, _) = run(LIMITS, |out| {
            // The code segment has bytes with a high entropy.
            let mut elf = vec![0_u8; 64 + 56];
            elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
            elf[16] = 2;
            elf[18] = 62;
            elf[20] = 1;
            elf[32] = 64;
            elf[52] = 64;
            elf[54] = 56;
            elf[56] = 1;
            elf[64] = 1;
            elf[68] = 5;
            elf[72] = 120;
            elf[96..100].copy_from_slice(&8192_u32.to_le_bytes());
            elf[104..108].copy_from_slice(&8192_u32.to_le_bytes());
            let mut state = 1_u32;
            elf.extend((0..8192).map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                state.to_be_bytes()[0]
            }));
            std::fs::write(out.join("packed"), elf).unwrap();
            std::fs::write(out.join("text"), b"text").unwrap();
        });
        let packed: Vec<bool> = files.iter().map(|file| file.record.packed).collect();
        assert_eq!(packed, [true, false]);
    }
}
