//! Documents that show if a sample encrypts files.

use std::path::{Path, PathBuf};

use super::results::ChangedFile;

/// Number of documents.
pub const COUNT: usize = 24;
const LINES: usize = 80;

/// Writes the documents below `dir` and returns their paths.
///
/// # Errors
///
/// Returns an I/O error when a file cannot be written.
pub fn create(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    std::fs::create_dir_all(dir)?;
    (0..COUNT)
        .map(|index| {
            let extension = ["txt", "csv", "md"][index % 3];
            let path = dir.join(format!("report-{:02}.{extension}", index + 1));
            let text = (0..LINES).fold(String::new(), |text, line| {
                text + &format!(
                    "Item {line}, quantity {}, checked by office\n",
                    line * index
                )
            });
            std::fs::write(&path, text)?;
            Ok(path)
        })
        .collect()
}

/// Counts the documents that the sample replaced with encrypted data. The new
/// file has the same name, or the same name with a different extension.
#[must_use]
pub fn encrypted(documents: &[PathBuf], files: &[ChangedFile]) -> u32 {
    let count = documents
        .iter()
        .filter(|document| {
            // `report-01` for `report-01.txt`, `report-01.txt.locked` and
            // `report-01.enc`.
            let stem = document.with_extension("");
            let stem = format!("{}.", stem.display());
            files
                .iter()
                .any(|file| file.high_entropy && file.path.starts_with(&stem))
        })
        .count();
    u32::try_from(count).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn changed(path: &str, high_entropy: bool) -> ChangedFile {
        ChangedFile {
            path: path.to_owned(),
            size: 4096,
            sha256: String::new(),
            executable: false,
            high_entropy,
            from_package: false,
        }
    }

    #[test]
    fn encrypted_documents_are_counted_with_each_naming_style() {
        let documents: Vec<PathBuf> = ["a-01.txt", "a-02.csv", "a-03.md", "a-04.md"]
            .iter()
            .map(|name| Path::new("/home/sample/Documents").join(name))
            .collect();
        let files = [
            changed("/home/sample/Documents/a-01.txt", true),
            changed("/home/sample/Documents/a-02.csv.locked", true),
            changed("/home/sample/Documents/a-02.csv", true),
            changed("/home/sample/Documents/a-03.enc", true),
            // A normal edit, and an unrelated archive.
            changed("/home/sample/Documents/a-04.md", false),
            changed("/home/sample/backup.tar.gz", true),
        ];
        assert_eq!(encrypted(&documents, &files), 3);
        assert_eq!(encrypted(&documents, &files[4..]), 0);
    }

    #[test]
    fn the_documents_are_not_encrypted_at_the_start() {
        let dir = std::env::temp_dir().join(format!("zorva-documents-{}", std::process::id()));
        let documents = create(&dir).unwrap();
        let limits = super::super::scan::ScanLimits {
            files: 100,
            bytes: 1 << 20,
        };
        let scan = super::super::scan::changed_files(
            &dir,
            std::time::SystemTime::UNIX_EPOCH,
            &std::collections::BTreeSet::new(),
            limits,
        );
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!((documents.len(), scan.files.len()), (COUNT, COUNT));
        assert!(scan.files.iter().all(|file| !file.high_entropy));
    }
}
