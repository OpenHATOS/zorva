//! Tests for the signature files and their disk image.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use axum::Router;
use axum::routing::get;
use uuid::Uuid;
use zorva_analyzer::Config;
use zorva_analyzer::signatures::{RuleSource, SignatureError, SignatureTools, Signatures};

const RULE: &str = "rule Test { condition: true }\n";
const RULE_SHA256: &str = "8617114bad261b65ee456f344ce0479da39bae3c18159caf6d572500cb372d9b";
/// Adds one database to `--datadir`, like an update of `freshclam`.
const FRESHCLAM: &str = r#"#!/bin/sh
for arg; do case "$arg" in --datadir=*) dir="${arg#--datadir=}";; --config-file=*) conf="${arg#--config-file=}";; esac; done
grep -q '^DatabaseMirror ' "$conf" || exit 9
ls "$dir" > "$(dirname "$0")/seen"
echo "$$" > "$dir/daily.cvd"
"#;

struct Fixture {
    root: PathBuf,
    yara_urls: Vec<String>,
    mkfs: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("zorva-sigs-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let fixture = Self {
            root,
            yara_urls: vec![],
            mkfs: SignatureTools::default().mkfs,
        };
        fixture.freshclam(FRESHCLAM);
        fixture
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn freshclam(&self, script: &str) {
        fs::write(self.path("freshclam"), script).unwrap();
        fs::set_permissions(self.path("freshclam"), fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn signatures(&self) -> Signatures {
        let config = Config::from_toml(&format!(
            "[server]\nurl = \"https://zorva.example.org\"\nstate_dir = \"{}\"\n[signatures]\nyara_urls = {:?}\n",
            self.root.display(),
            self.yara_urls,
        ))
        .unwrap();
        let tools = SignatureTools {
            freshclam: self.path("freshclam"),
            mkfs: self.mkfs.clone(),
        };
        Signatures::new(config.signatures, tools).unwrap()
    }

    fn image(&self) -> PathBuf {
        self.path("signatures.img")
    }

    /// Reads a file from the disk image.
    fn read(&self, name: &str) -> String {
        let output = Command::new("debugfs")
            .args(["-R", &format!("cat {name}")])
            .arg(self.image())
            .output()
            .unwrap();
        String::from_utf8(output.stdout).unwrap()
    }
}

async fn serve(rules: &'static str) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route("/good.yar", get(move || async move { rules }))
        .route("/page.yar", get(|| async { "<html>rule condition</html>" }));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    origin
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn signatures_update_builds_a_read_only_disk() {
    let mut fixture = Fixture::new();
    let origin = serve(RULE).await;
    fixture.yara_urls = vec![format!("{origin}/good.yar#sha256={RULE_SHA256}")];
    fs::create_dir_all(fixture.path("signatures/trusted-keys")).unwrap();
    fs::write(fixture.path("signatures/trusted-keys/vendor.asc"), "KEY").unwrap();
    let signatures = fixture.signatures();
    assert!(signatures.is_stale());

    signatures.update().await.unwrap();
    assert!(!signatures.is_stale());
    let image = signatures.image().await.unwrap();
    assert_eq!(image.path, fixture.image());
    assert!(image.has_clamav && image.has_yara && !image.yara_incomplete);
    let mode = fs::metadata(&image.path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o444);
    assert_eq!(fixture.read("/yara/good/downloaded.yar"), RULE);
    assert_eq!(fixture.read("/trusted-keys/vendor.asc"), "KEY");
    let first = fixture.read("/clamav/daily.cvd");
    assert_ne!(first, "");

    // The next update gives `freshclam` the current files.
    signatures.update().await.unwrap();
    assert_eq!(
        fs::read_to_string(fixture.path("seen")).unwrap(),
        "daily.cvd\n"
    );
    assert_ne!(fixture.read("/clamav/daily.cvd"), first);
    assert_eq!(
        names(&fixture.path("signatures")),
        ["clamav", "freshclam.conf", "trusted-keys", "yara"],
        "no temporary file stays"
    );

    // An old update needs a repeat.
    let old = SystemTime::now() - Duration::from_hours(25);
    fs::File::open(fixture.path("signatures.updated"))
        .unwrap()
        .set_modified(old)
        .unwrap();
    assert!(signatures.is_stale());
}

#[tokio::test]
async fn signatures_failed_update_keeps_the_last_good_files() {
    let mut fixture = Fixture::new();
    let origin = serve(RULE).await;
    let good = format!("{origin}/good.yar#sha256={RULE_SHA256}");
    fixture.yara_urls = vec![good.clone()];
    fixture.signatures().update().await.unwrap();
    let database = fixture.read("/clamav/daily.cvd");

    // The update writes a bad file before it fails.
    fixture.freshclam(&FRESHCLAM.replace("echo \"$$\" >", "echo 'mirror is down'; echo bad >"));
    fs::write(
        fixture.path("freshclam"),
        fs::read_to_string(fixture.path("freshclam")).unwrap() + "exit 11\n",
    )
    .unwrap();
    fixture.yara_urls = vec![
        good.replace("#sha256=", "#sha256=0")
            .replace(RULE_SHA256, &RULE_SHA256[1..]),
    ];
    let error = fixture.signatures().update().await.unwrap_err().to_string();
    assert!(error.contains("mirror is down"), "{error}");
    assert!(error.contains("the SHA-256 is"), "{error}");
    let image = fixture.signatures().image().await.unwrap();
    assert!(image.has_clamav && image.has_yara);
    assert_eq!(fixture.read("/clamav/daily.cvd"), database);
    assert_eq!(fixture.read("/yara/good/downloaded.yar"), RULE);
}

#[tokio::test]
async fn signatures_with_one_bad_source_update_the_other_sources() {
    let mut fixture = Fixture::new();
    let origin = serve("<html>rule condition</html>").await;
    let hash = sha256("<html>rule condition</html>");
    fixture.yara_urls = vec![format!("{origin}/page.yar#sha256={hash}")];
    let signatures = fixture.signatures();
    let error = signatures.update().await.unwrap_err();
    assert!(
        matches!(&error, SignatureError::Update(errors) if errors.len() == 1),
        "{error}"
    );
    assert!(
        error.to_string().contains("not a YARA rule file"),
        "{error}"
    );
    let image = signatures.image().await.unwrap();
    assert!(image.has_clamav && !image.has_yara);
    assert!(image.yara_incomplete);
    assert!(signatures.is_stale(), "the next check must try again");
}

/// The guest reads the disk image, so new downloads do not count before they are in it.
#[tokio::test]
async fn signatures_that_are_not_in_the_image_are_missing() {
    let mut fixture = Fixture::new();
    fixture.signatures().image().await.unwrap();
    let origin = serve(RULE).await;
    fixture.yara_urls = vec![format!("{origin}/good.yar#sha256={RULE_SHA256}")];
    let mkfs = std::mem::replace(&mut fixture.mkfs, "false".into());
    fixture.signatures().update().await.unwrap_err();
    let image = fixture.signatures().image().await.unwrap();
    assert!(!image.has_clamav && !image.has_yara && image.yara_incomplete);

    fixture.mkfs = mkfs;
    fixture.signatures().update().await.unwrap();
    let image = fixture.signatures().image().await.unwrap();
    assert!(image.has_clamav && image.has_yara && !image.yara_incomplete);
}

/// The service and the manual command can update at the same time.
#[tokio::test]
async fn signatures_updates_of_two_processes_do_not_overlap() {
    let fixture = Fixture::new();
    fixture.freshclam(&FRESHCLAM.replace(
        "grep -q",
        "mkdir \"$(dirname \"$0\")/busy\" || exit 8\nsleep 0.3\nrmdir \"$(dirname \"$0\")/busy\"\ngrep -q",
    ));
    let (service, command) = (fixture.signatures(), fixture.signatures());
    let (service, command) = tokio::join!(service.update(), command.update());
    service.unwrap();
    command.unwrap();
}

#[tokio::test]
async fn signatures_remove_rules_that_are_not_configured() {
    let mut fixture = Fixture::new();
    let origin = serve(RULE).await;
    fixture.yara_urls = vec![format!("{origin}/good.yar#sha256={RULE_SHA256}")];
    fixture.signatures().update().await.unwrap();
    // The administrator can add local rules.
    fs::create_dir_all(fixture.path("signatures/yara/local")).unwrap();
    fs::write(fixture.path("signatures/yara/local/own.yar"), RULE).unwrap();
    fixture.yara_urls = vec![];
    fixture.signatures().update().await.unwrap();
    assert_eq!(names(&fixture.path("signatures/yara")), ["local"]);
    assert_eq!(fixture.read("/yara/local/own.yar"), RULE);
}

#[tokio::test]
async fn signatures_without_local_files_give_an_empty_disk() {
    let fixture = Fixture::new();
    let image = fixture.signatures().image().await.unwrap();
    assert!(!image.has_clamav && !image.has_yara);
    assert!(image.path.exists());
    assert!(!fixture.path("seen").exists(), "a run does not download");
}

fn sha256(text: &str) -> String {
    use std::fmt::Write as _;
    let digest = ring::digest::digest(&ring::digest::SHA256, text.as_bytes());
    digest.as_ref().iter().fold(String::new(), |mut hex, byte| {
        let _ = write!(hex, "{byte:02x}");
        hex
    })
}

#[test]
fn rule_source_needs_https_or_a_hash() {
    let source = RuleSource::parse("https://rules.example.org/a/My%20set.v2.yar").unwrap();
    assert_eq!((source.name.as_str(), source.sha256), ("My20setv2", None));
    let hash = "A".repeat(64);
    let source = RuleSource::parse(&format!("http://h/#sha256={hash}")).unwrap();
    assert_eq!(source.name, "rules");
    assert_eq!(source.sha256, Some("a".repeat(64)));
    assert_eq!(source.url.as_str(), "http://h/");
    for bad in [
        "http://h/a.yar",
        "file:///a.yar",
        "https://h/a.yar#sha256=12",
        "https://h/a.yar#x",
    ] {
        assert!(RuleSource::parse(bad).is_err(), "{bad}");
    }
}
