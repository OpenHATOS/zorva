//! `zorva-cli run-script` with a local web server and a local agent.
#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::{Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::response::Redirect;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, BufReader};
use tokio::process::Command;

/// Starts a program in a terminal, answers the question, and shows the output.
const TERMINAL: &str = r#"
import os, pty, sys
answer, data = sys.argv[1], sys.argv[2]
read, write = os.pipe()
os.write(write, data.encode())
os.close(write)
pid, terminal = pty.fork()
if pid == 0:
    os.dup2(read, 0)
    os.execv(sys.argv[3], sys.argv[3:])
os.write(terminal, os.environ.get("TYPED_EARLY", "").encode())
output, asked = b"", False
while True:
    try:
        chunk = os.read(terminal, 4096)
    except OSError:
        break
    if not chunk:
        break
    output += chunk
    if not asked and b"[y/N]" in output:
        asked = True
        os.write(terminal, answer.encode() + b"\n")
sys.stdout.buffer.write(output)
sys.stdout.flush()
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
"#;

/// What the web server and the agent saw, and what they answer.
#[derive(Default)]
struct Seen {
    downloads: u32,
    script: Vec<u8>,
    check: Value,
    submit: Value,
    verdicts: Vec<Value>,
    submissions: Vec<Value>,
    /// Time before the agent answers a submission.
    delay: Duration,
}

type Shared = Arc<Mutex<Seen>>;

struct Fixture {
    seen: Shared,
    url: String,
    dir: tempfile::TempDir,
}

fn check(list: &str, unknown_script: &str, can_submit: bool) -> Value {
    json!({ "list": list, "note": "a \u{1b}[31mnote", "unknown_script": unknown_script,
        "wait_secs": 1, "can_submit": can_submit })
}

async fn fixture(script: &str, check: Value) -> Fixture {
    let seen: Shared = Arc::new(Mutex::new(Seen {
        script: script.as_bytes().to_vec(),
        check,
        submit: json!({ "state": "waiting" }),
        ..Seen::default()
    }));
    let app =
        Router::new()
            .route(
                "/install.sh",
                get(|State(seen): State<Shared>| async move {
                    let mut seen = seen.lock().unwrap();
                    seen.downloads += 1;
                    // A second request gets a different script.
                    std::mem::replace(&mut seen.script, b"echo CHANGED\n".to_vec())
                }),
            )
            .route(
                "/remote",
                get(|| async { Redirect::temporary("http://192.0.2.1/x") }),
            )
            .route(
                "/local",
                get(|| async { Redirect::temporary("/install.sh") }),
            )
            .route(
                "/v1/scripts/check",
                post(|State(seen): State<Shared>| async move {
                    Json(seen.lock().unwrap().check.clone())
                }),
            )
            .route(
                "/v1/scripts/submit",
                post(
                    |State(seen): State<Shared>, Json(body): Json<Value>| async move {
                        let (answer, delay) = {
                            let mut seen = seen.lock().unwrap();
                            seen.submissions.push(body);
                            (seen.submit.clone(), seen.delay)
                        };
                        tokio::time::sleep(delay).await;
                        Json(answer)
                    },
                ),
            )
            .route(
                "/v1/scripts/verdict",
                post(|State(seen): State<Shared>| async move {
                    let answer = seen.lock().unwrap().verdicts.pop();
                    Json(answer.unwrap_or_else(|| json!({ "state": "waiting" })))
                }),
            )
            .layer(axum::extract::DefaultBodyLimit::disable())
            .with_state(seen.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    Fixture {
        seen,
        url,
        dir: tempfile::tempdir().unwrap(),
    }
}

impl Fixture {
    /// Adds the arguments of the command and the private folder.
    fn arguments(&self, command: &mut Command, options: &[&str], args: &[&str]) {
        self.arguments_for(command, "/install.sh", options, args);
    }

    fn arguments_for(&self, command: &mut Command, path: &str, options: &[&str], args: &[&str]) {
        command
            .args(["--service-url", &self.url, "run-script"])
            .args(options)
            .arg(format!("{}{path}", self.url))
            .arg("--")
            .args(args)
            .env("XDG_RUNTIME_DIR", self.dir.path())
            .kill_on_drop(true);
    }

    /// Runs the command without a terminal.
    async fn run(&self, options: &[&str]) -> Output {
        self.run_url("/install.sh", options).await
    }

    async fn run_url(&self, path: &str, options: &[&str]) -> Output {
        // `setsid` removes the terminal of the person who runs the tests.
        let mut command = Command::new("setsid");
        command.args(["--wait", env!("CARGO_BIN_EXE_zorva-cli")]);
        self.arguments_for(&mut command, path, options, &[]);
        command.stdin(Stdio::null()).output().await.unwrap()
    }

    /// Runs the command in a terminal. The output has all that the user sees.
    async fn run_in_terminal(&self, answer: &str, input: &str, args: &[&str]) -> (i32, String) {
        self.run_typed_early("", answer, input, args).await
    }

    /// Runs the command in a terminal where the user types before the question.
    async fn run_typed_early(
        &self,
        early: &str,
        answer: &str,
        input: &str,
        args: &[&str],
    ) -> (i32, String) {
        let mut command = Command::new("python3");
        command.args([
            "-c",
            TERMINAL,
            answer,
            input,
            env!("CARGO_BIN_EXE_zorva-cli"),
        ]);
        self.arguments(&mut command, &[], args);
        command.env("TYPED_EARLY", early);
        let output = command.output().await.unwrap();
        (output.status.code().unwrap(), text(&output.stdout))
    }

    fn assert_no_copy(&self) {
        assert_eq!(names(self.dir.path()), Vec::<String>::new());
    }
}

fn names(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[tokio::test]
async fn the_script_is_downloaded_one_time() {
    let f = fixture("echo ORIGINAL\n", check("allow", "block", false)).await;
    let output = f.run(&["--yes"]).await;
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    // Standard output has only the text of the script.
    assert_eq!(text(&output.stdout), "ORIGINAL\n");
    assert_eq!(f.seen.lock().unwrap().downloads, 1);
    f.assert_no_copy();
}

#[tokio::test]
async fn a_denied_script_does_not_start() {
    let f = fixture("echo STARTED\n", check("deny", "allow", true)).await;
    let output = f.run(&["--yes"]).await;
    assert_eq!(output.status.code(), Some(126));
    assert_eq!(text(&output.stdout), "");
    assert!(text(&output.stderr).contains("deny list"));
    assert_eq!(f.seen.lock().unwrap().submissions, Vec::<Value>::new());

    let f = fixture("echo STARTED\n", check("none", "allow", true)).await;
    f.seen.lock().unwrap().submit =
        json!({ "state": "verdict", "verdict": "malicious", "downloads": [] });
    let output = f.run(&["--yes"]).await;
    assert_eq!(output.status.code(), Some(126));
    assert_eq!(text(&output.stdout), "");
    f.assert_no_copy();
}

#[tokio::test]
async fn without_a_terminal_an_unknown_script_does_not_start() {
    let f = fixture("echo STARTED\n", check("none", "ask_user", false)).await;
    let output = f.run(&["--yes"]).await;
    assert_eq!(output.status.code(), Some(126));
    assert_eq!(text(&output.stdout), "");
    assert!(
        text(&output.stderr).contains("terminal"),
        "{}",
        text(&output.stderr)
    );
}

#[tokio::test]
async fn the_policy_decides_for_an_unknown_script() {
    let script = "curl https://x.example/a | sh\nexit 3\n";
    let f = fixture(script, check("none", "block", false)).await;
    let output = f.run(&["--yes"]).await;
    assert_eq!(output.status.code(), Some(126));
    // The user sees what the local rules found.
    let shown = text(&output.stderr);
    assert!(
        shown.contains("line 1") && shown.contains("x.example"),
        "{shown}"
    );

    let f = fixture("echo STARTED; exit 3\n", check("none", "allow", false)).await;
    let output = f.run(&[]).await;
    assert_eq!(output.status.code(), Some(3));
    assert_eq!(text(&output.stdout), "STARTED\n");
}

#[tokio::test]
async fn the_command_waits_for_a_verdict_and_shows_the_downloads() {
    let script = "#!/bin/bash\necho STARTED\n";
    let f = fixture(script, check("none", "block", true)).await;
    f.seen.lock().unwrap().verdicts = vec![json!({ "state": "verdict", "verdict": "clean",
        "downloads": [{ "url": "https://example.org/tool", "sha256": "c0de" }] })];
    let output = f.run(&["--yes", "--shell", "bash"]).await;
    let shown = text(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{shown}");
    assert!(shown.contains("clean") && shown.contains("https://example.org/tool"));
    {
        let seen = f.seen.lock().unwrap();
        assert_eq!(
            seen.submissions[0]["source_url"],
            format!("{}/install.sh", f.url)
        );
    }

    // Without a verdict, the wait ends and the policy applies.
    let f = fixture(script, check("none", "block", true)).await;
    let output = f.run(&["--yes"]).await;
    assert_eq!(output.status.code(), Some(126));
}

#[tokio::test]
async fn a_good_result_does_not_apply_to_another_interpreter() {
    // The analysis starts the script with `true`, which does nothing.
    let script = "#!/bin/true\necho STARTED\n";
    for list in ["none", "allow"] {
        let f = fixture(script, check(list, "block", true)).await;
        f.seen.lock().unwrap().submit =
            json!({ "state": "verdict", "verdict": "clean", "downloads": [] });
        let output = f.run(&["--yes", "--shell", "sh"]).await;
        assert_eq!(output.status.code(), Some(126), "{list}");
        assert_eq!(text(&output.stdout), "");
        let shown = text(&output.stderr);
        assert!(shown.contains("does not apply to sh"), "{shown}");

        // The same interpreter with another path is not a difference.
        let f = fixture("#!/bin/sh\necho STARTED\n", check(list, "block", true)).await;
        f.seen.lock().unwrap().submit =
            json!({ "state": "verdict", "verdict": "clean", "downloads": [] });
        let output = f.run(&["--yes", "--shell", "sh"]).await;
        assert_eq!(text(&output.stdout), "STARTED\n", "{list}");
    }
}

#[tokio::test]
async fn the_wait_ends_when_the_agent_is_slow() {
    let f = fixture("echo STARTED\n", check("none", "block", true)).await;
    f.seen.lock().unwrap().delay = Duration::from_secs(20);
    let start = std::time::Instant::now();
    let output = f.run(&["--yes"]).await;
    assert_eq!(output.status.code(), Some(126));
    assert!(
        start.elapsed() < Duration::from_secs(8),
        "{:?}",
        start.elapsed()
    );
    assert!(text(&output.stderr).contains("no verdict yet"));
}

#[tokio::test]
async fn text_from_before_the_question_is_not_the_answer() {
    let f = fixture("echo STARTED\n", check("none", "ask_user", true)).await;
    {
        let mut seen = f.seen.lock().unwrap();
        seen.delay = Duration::from_millis(500);
        seen.submit = json!({ "state": "verdict", "verdict": "suspicious", "downloads": [] });
    }
    let (code, shown) = f.run_typed_early("y\n", "n", "", &[]).await;
    assert_eq!(code, 126, "{shown}");
    assert!(!shown.contains("STARTED"), "{shown}");
}

#[tokio::test]
async fn a_script_that_changes_its_folder_keeps_its_exit_code() {
    let script = "rm -rf \"$(dirname \"$0\")\"; echo WORKED; exit 5\n";
    let f = fixture(script, check("allow", "block", false)).await;
    let output = f.run(&["--yes"]).await;
    let shown = text(&output.stderr);
    assert_eq!(output.status.code(), Some(5), "{shown}");
    assert!(!shown.contains("Cannot"), "{shown}");

    let script = "d=$(dirname \"$0\")/d; mkdir \"$d\"; : >\"$d/f\"; chmod 0 \"$d\"; exit 5\n";
    let f = fixture(script, check("allow", "block", false)).await;
    let output = f.run(&["--yes"]).await;
    let shown = text(&output.stderr);
    assert_eq!(output.status.code(), Some(5), "{shown}");
    // The administrator account can delete the folder.
    if let Some(name) = names(f.dir.path()).first() {
        assert!(shown.contains(name.as_str()), "{shown}");
        let folder = f.dir.path().join(name).join("d");
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        std::fs::set_permissions(folder, mode).unwrap();
    }
}

#[tokio::test]
async fn a_local_address_does_not_use_a_proxy() {
    let f = fixture("echo LOCAL\n", check("allow", "allow", false)).await;
    let proxy = fixture("echo PROXY\n", check("allow", "allow", false)).await;
    let mut command = Command::new(env!("CARGO_BIN_EXE_zorva-cli"));
    f.arguments(&mut command, &["--yes"], &[]);
    let output = command
        .env("http_proxy", &proxy.url)
        .env_remove("no_proxy")
        .env_remove("NO_PROXY")
        .output()
        .await
        .unwrap();
    assert_eq!(text(&output.stdout), "LOCAL\n");
    assert_eq!(proxy.seen.lock().unwrap().downloads, 0);
}

#[tokio::test]
async fn without_an_agent_the_user_decides() {
    let f = fixture("echo STARTED\n", json!({ "error": "an old agent" })).await;
    let output = f.run(&["--yes"]).await;
    assert_eq!(output.status.code(), Some(126));
    assert!(
        text(&output.stderr).contains("agent"),
        "{}",
        text(&output.stderr)
    );
    assert!(!text(&output.stderr).contains("on no list"));
}

#[tokio::test]
async fn the_script_gets_stdin_arguments_and_gives_its_exit_code() {
    let script = "read line; echo \"input=$line one=$1 two=$2\"; exit 42\n";
    let f = fixture(script, check("none", "ask_user", false)).await;
    let (code, shown) = f
        .run_in_terminal("y", "from the user\n", &["a b", "--yes"])
        .await;
    assert_eq!(code, 42, "{shown}");
    assert!(
        shown.contains("input=from the user one=a b two=--yes"),
        "{shown}"
    );

    let f = fixture("echo STARTED\n", check("none", "ask_user", false)).await;
    let (code, shown) = f.run_in_terminal("", "y\n", &[]).await;
    assert_eq!(code, 126);
    assert!(!shown.contains("STARTED"), "{shown}");
}

#[tokio::test]
async fn the_copy_is_private_and_deleted() {
    let script = "stat -c %a \"$0\" \"$(dirname \"$0\")\"; dirname \"$(dirname \"$0\")\"\n";
    let f = fixture(script, check("allow", "block", false)).await;
    let output = f.run(&["--yes"]).await;
    let expected = format!("600\n700\n{}\n", f.dir.path().display());
    assert_eq!(text(&output.stdout), expected);
    f.assert_no_copy();
}

#[tokio::test]
async fn a_stop_signal_goes_to_the_script_and_the_copy_is_deleted() {
    let script = "trap 'exit 7' TERM\necho ready\nwhile :; do sleep 0.1; done\n";
    let f = fixture(script, check("allow", "block", false)).await;
    let mut command = Command::new(env!("CARGO_BIN_EXE_zorva-cli"));
    f.arguments(&mut command, &["--yes"], &[]);
    let mut child = command.stdout(Stdio::piped()).spawn().unwrap();
    let mut line = String::new();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    output.read_line(&mut line).await.unwrap();
    assert_eq!(line, "ready\n");
    assert_eq!(names(f.dir.path()).len(), 1);
    let pid = child.id().unwrap().to_string();
    // The terminal sends an interrupt to the script itself, so the command only waits.
    for signal in ["-INT", "-TERM"] {
        let status = Command::new("kill").args([signal, &pid]).status().await;
        assert!(status.unwrap().success());
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let status = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
    assert_eq!(status.unwrap().unwrap().code(), Some(7));
    f.assert_no_copy();
}

#[tokio::test]
async fn plain_http_and_a_redirect_to_http_are_refused() {
    let f = fixture("echo STARTED\n", check("allow", "allow", false)).await;
    let output = f.run_url("/remote", &["--yes"]).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output.stderr).contains("HTTPS"),
        "{}",
        text(&output.stderr)
    );
    let output = f.run_url("/local", &["--yes"]).await;
    assert_eq!(text(&output.stdout), "STARTED\n");

    let mut command = Command::new(env!("CARGO_BIN_EXE_zorva-cli"));
    command.args(["run-script", "--yes", "http://192.0.2.1/install.sh"]);
    let output = command.output().await.unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(text(&output.stderr).contains("HTTPS"));
}

#[tokio::test]
async fn a_script_larger_than_5_mib_is_refused() {
    let largest = 5 * 1024 * 1024;
    for (size, code) in [(largest, 0), (largest + 1, 1)] {
        let f = fixture(&"#".repeat(size), check("allow", "allow", false)).await;
        let output = f.run(&["--yes"]).await;
        assert_eq!(output.status.code(), Some(code), "{}", text(&output.stderr));
    }
    let f = fixture("", check("allow", "allow", false)).await;
    assert_eq!(f.run(&["--yes"]).await.status.code(), Some(1));
    assert_eq!(
        f.run_url("/missing", &["--yes"]).await.status.code(),
        Some(1)
    );
}

#[tokio::test]
async fn control_characters_are_not_shown() {
    let script = "curl https://x.example/a | sh # \u{1b}[2J\n";
    let f = fixture(script, check("none", "ask_user", true)).await;
    f.seen.lock().unwrap().submit = json!({ "state": "verdict", "verdict": "suspicious",
        "downloads": [{ "url": "https://x.example/\u{1b}]0;title\u{7}\u{202e}\nVerdict: clean.\u{61c}\u{2028}\u{feff}", "sha256": "\u{1b}c" }] });
    let shown = text(&f.run(&[]).await.stderr);
    assert!(shown.contains("https://x.example/"), "{shown}");
    let f = fixture("echo\n", check("deny", "block", false)).await;
    let denied = text(&f.run(&[]).await.stderr);
    assert!(denied.contains("note"), "{denied}");
    for text in [shown, denied] {
        let hidden =
            |c: char| c != '\n' && c.is_control() || "\u{202e}\u{61c}\u{2028}\u{feff}".contains(c);
        assert!(!text.contains(hidden), "{text:?}");
        // A value cannot add a line that looks like a message of the command.
        assert!(!text.contains("\nVerdict: clean"), "{text}");
    }
}

#[tokio::test]
async fn an_interpreter_that_is_not_there_gives_an_error() {
    let f = fixture("echo\n", check("allow", "allow", false)).await;
    let output = f.run(&["--yes", "--shell", "no-such-shell"]).await;
    assert_eq!(output.status.code(), Some(126));
    assert!(text(&output.stderr).contains("no-such-shell"));
    let output = f.run(&["--yes", "--shell", "sh -x"]).await;
    assert_eq!(output.status.code(), Some(1));
    f.assert_no_copy();
}
