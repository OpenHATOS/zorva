//! File type detection with `file` and `goblin`.

use std::path::Path;

use goblin::elf::Elf;
use goblin::elf::dynamic::DF_1_PIE;
use goblin::elf::header::{ET_DYN, ET_EXEC};
use goblin::elf::program_header::{PF_X, PT_INTERP, PT_LOAD};

use super::{ToolCommand, ToolContext, truncate};
use crate::results::{BinaryFormat, FileTypeResult};

/// MIME type for a file that `file` could not examine.
pub const UNKNOWN_MIME: &str = "application/octet-stream";
const FILES_PER_COMMAND: usize = 500;
/// Compressed or encrypted code has almost 8 bits for each byte. Normal
/// machine code has about 6.
const PACKED_ENTROPY: f64 = 7.2;
const MIN_ENTROPY_BYTES: usize = 4096;

/// Finds the type of the sample.
pub fn identify(context: &mut ToolContext<'_>, sample: &Path) -> Option<FileTypeResult> {
    let mime = mime_types(context, &[sample]).pop().flatten();
    let bytes = match std::fs::read(sample) {
        Ok(bytes) => bytes,
        Err(error) => {
            context.error("goblin", &format!("cannot read the sample: {error}"));
            Vec::new()
        }
    };
    let (format, packed) = classify(&bytes);
    mime.map(|mime| FileTypeResult {
        mime,
        format,
        packed,
        program: is_program(&bytes),
        appimage: is_appimage(&bytes),
    })
}

/// Returns `true` for an ELF file that Linux can start. `file` gives the same
/// type for a library and for some programs.
fn is_program(bytes: &[u8]) -> bool {
    let Ok(header) = Elf::parse_header(bytes) else {
        return false;
    };
    match header.e_type {
        ET_EXEC => true,
        // A file that the parser cannot read can still start, so it is a
        // program. The dynamic run then shows its behavior.
        ET_DYN => Elf::parse(bytes).map_or(true, |elf| {
            elf.program_headers
                .iter()
                .any(|segment| segment.p_type == PT_INTERP)
                || elf
                    .dynamic
                    .is_some_and(|dynamic| dynamic.info.flags_1 & DF_1_PIE != 0)
        }),
        _ => false,
    }
}

/// Returns `true` for an `AppImage` of type 1 or 2.
fn is_appimage(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x7fELF") && matches!(bytes.get(8..11), Some(b"AI\x01" | b"AI\x02"))
}

/// Returns `true` for a file that capa and FLOSS can examine.
#[must_use]
pub fn is_executable(file_type: &FileTypeResult) -> bool {
    file_type.format != BinaryFormat::Other
}

/// Returns the MIME type of each file, in the same order.
pub fn mime_types(context: &mut ToolContext<'_>, paths: &[&Path]) -> Vec<Option<String>> {
    let mut types = Vec::with_capacity(paths.len());
    for chunk in paths.chunks(FILES_PER_COMMAND) {
        let command = chunk.iter().fold(
            ToolCommand::new("file", &["--mime-type", "--brief", "--"]),
            |command, path| command.arg(*path),
        );
        let parsed = context
            .run(&command, &[0])
            .map(|output| parse_mime_types(&output.stdout));
        match parsed {
            Some(parsed) if parsed.len() == chunk.len() => {
                types.extend(parsed.into_iter().map(Some));
            }
            Some(_) => {
                context.error("file", "the number of results differs from the files");
                types.extend(chunk.iter().map(|_| None));
            }
            None => types.extend(chunk.iter().map(|_| None)),
        }
    }
    types
}

fn parse_mime_types(stdout: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(stdout)
        .lines()
        .map(|line| truncate(line.trim()))
        .collect()
}

/// Returns the executable format, and whether the code of an ELF is packed.
#[must_use]
pub fn classify(bytes: &[u8]) -> (BinaryFormat, bool) {
    let Some(Ok(magic)) = bytes.get(..16).map(<[u8; 16]>::try_from) else {
        return (BinaryFormat::Other, false);
    };
    match goblin::peek_bytes(&magic) {
        Ok(goblin::Hint::Elf(_)) => (BinaryFormat::Elf, elf_is_packed(bytes)),
        Ok(goblin::Hint::PE) if goblin::pe::PE::parse(bytes).is_ok() => (BinaryFormat::Pe, false),
        _ => (BinaryFormat::Other, false),
    }
}

fn elf_is_packed(bytes: &[u8]) -> bool {
    let Ok(header) = Elf::parse_header(bytes) else {
        return false;
    };
    let Ok(elf) = Elf::parse(bytes) else {
        // UPX and similar tools can remove tables that the parser needs.
        return header.e_shnum == 0 && has_upx_marker(bytes);
    };
    if elf.section_headers.is_empty() && has_upx_marker(bytes) {
        return true;
    }
    elf.program_headers
        .iter()
        .filter(|segment| segment.p_type == PT_LOAD && segment.p_flags & PF_X != 0)
        .filter_map(|segment| {
            let start = usize::try_from(segment.p_offset).ok()?;
            let length = usize::try_from(segment.p_filesz).ok()?;
            bytes.get(start..start.checked_add(length)?)
        })
        .any(|code| code.len() >= MIN_ENTROPY_BYTES && entropy(code) >= PACKED_ENTROPY)
}

fn has_upx_marker(bytes: &[u8]) -> bool {
    bytes.windows(4).any(|window| window == b"UPX!")
}

/// Number of times that each byte value occurs.
pub(crate) struct ByteCounts([u64; 256]);

impl Default for ByteCounts {
    fn default() -> Self {
        Self([0; 256])
    }
}

impl ByteCounts {
    pub(crate) fn add(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0[usize::from(*byte)] += 1;
        }
    }

    pub(crate) fn total(&self) -> u64 {
        self.0.iter().sum()
    }

    /// Shannon entropy in bits for each byte.
    #[expect(
        clippy::cast_precision_loss,
        reason = "sizes are far below 2^52, and the result is a heuristic"
    )]
    pub(crate) fn entropy(&self) -> f64 {
        let total = self.total() as f64;
        self.0
            .iter()
            .filter(|count| **count > 0)
            .map(|count| {
                let share = *count as f64 / total;
                -share * share.log2()
            })
            .sum()
    }
}

fn entropy(bytes: &[u8]) -> f64 {
    let mut counts = ByteCounts::default();
    counts.add(bytes);
    counts.entropy()
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{FakeRunner, output};
    use super::*;
    use crate::results::StaticRunResult;

    /// Makes a minimal 64-bit ELF with one executable segment.
    fn elf_with_code(code: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0");
        for half in [2u16, 62] {
            bytes.extend_from_slice(&half.to_le_bytes());
        }
        bytes.extend_from_slice(&1u32.to_le_bytes());
        for word in [0x40_0078u64, 64, 0] {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        bytes.extend_from_slice(&0u32.to_le_bytes());
        for half in [64u16, 56, 1, 64, 0, 0] {
            bytes.extend_from_slice(&half.to_le_bytes());
        }
        for word in [1u32, 5] {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        let size = u64::try_from(code.len()).unwrap();
        for word in [120u64, 0x40_0078, 0x40_0078, size, size, 0x1000] {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        assert_eq!(bytes.len(), 120);
        bytes.extend_from_slice(code);
        bytes
    }

    #[test]
    fn elf_is_packed_only_with_compressed_code_or_a_upx_marker() {
        let plain = elf_with_code(&b"\x48\x89\xe5\x90".repeat(4096));
        assert_eq!(classify(&plain), (BinaryFormat::Elf, false));
        let random: Vec<u8> = (0..=255u8).cycle().take(16_384).collect();
        assert_eq!(classify(&elf_with_code(&random)), (BinaryFormat::Elf, true));
        assert_eq!(
            classify(&elf_with_code(b"....UPX!....")),
            (BinaryFormat::Elf, true)
        );
    }

    #[test]
    fn a_program_is_not_a_library_or_an_object_file() {
        let mut elf = elf_with_code(b"code");
        assert!(is_program(&elf));
        // ET_REL, then ET_DYN without an interpreter and without the PIE flag.
        for kind in [1u8, 3] {
            elf[16] = kind;
            assert!(!is_program(&elf), "{kind}");
        }
        // PT_INTERP.
        elf[64] = 3;
        assert!(is_program(&elf));
        assert!(is_program(&std::fs::read("/proc/self/exe").unwrap()));
        assert!(!is_program(b"#!/bin/sh\n"));
    }

    #[test]
    fn an_appimage_has_its_own_magic() {
        let mut elf = elf_with_code(b"code");
        assert!(!is_appimage(&elf));
        elf[8..11].copy_from_slice(b"AI\x02");
        assert!(is_appimage(&elf));
        assert!(!is_appimage(b"12345678AI\x02"));
    }

    #[test]
    fn pe_needs_more_than_the_mz_magic() {
        let mut bytes = b"MZ".to_vec();
        bytes.extend_from_slice(&[0; 200]);
        assert_eq!(classify(&bytes), (BinaryFormat::Other, false));

        // DOS header, PE signature, COFF header and PE32+ optional header.
        let mut pe = vec![0u8; 0x40];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3c] = 0x40;
        pe.extend_from_slice(b"PE\0\0");
        pe.extend_from_slice(&0x8664u16.to_le_bytes());
        pe.extend_from_slice(&[0; 14]);
        pe.extend_from_slice(&240u16.to_le_bytes());
        pe.extend_from_slice(&0x22u16.to_le_bytes());
        let mut optional = vec![0u8; 240];
        optional[..2].copy_from_slice(&0x20bu16.to_le_bytes());
        optional[32..36].copy_from_slice(&0x1000u32.to_le_bytes());
        optional[36..40].copy_from_slice(&0x200u32.to_le_bytes());
        optional[108..112].copy_from_slice(&16u32.to_le_bytes());
        pe.extend_from_slice(&optional);
        assert_eq!(classify(&pe), (BinaryFormat::Pe, false));
    }

    #[test]
    fn short_and_text_files_are_not_executables() {
        assert_eq!(classify(b"MZ"), (BinaryFormat::Other, false));
        assert_eq!(
            classify(b"#!/bin/sh\necho a long enough script\n"),
            (BinaryFormat::Other, false)
        );
    }

    #[test]
    fn mime_types_keep_the_order_and_reject_a_wrong_count() {
        let mut runner =
            FakeRunner::new(|_| Ok(output(0, "text/x-shellscript\napplication/gzip\n")));
        let mut context = ToolContext {
            runner: &mut runner,
            result: StaticRunResult::default(),
        };
        let types = mime_types(&mut context, &[Path::new("/a"), Path::new("/b")]);
        assert_eq!(types[1].as_deref(), Some("application/gzip"));
        assert_eq!(mime_types(&mut context, &[Path::new("/a")]), [None]);
        assert_eq!(context.result.tool_errors.len(), 1);
    }
}
