//! A web server in its own network namespace, with a public address that only
//! the namespace of the test can reach.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

/// Address of the test host.
pub const HOST: &str = "93.184.216.1";
/// Address of the web server. It has the file `/tool` with the text `tool`.
pub const ORIGIN: &str = "93.184.216.34";

struct Killed(Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Runs a shell command in a network namespace. Returns its output.
pub fn run_in(namespace: &Path, command: &str) -> (bool, String) {
    let output = Command::new("nsenter")
        .arg(format!("--net={}", namespace.display()))
        .args(["sh", "-c", command])
        .env_remove("http_proxy")
        .output()
        .unwrap();
    let text = [output.stdout, output.stderr].concat();
    (
        output.status.success(),
        String::from_utf8_lossy(&text).into_owned(),
    )
}

fn run(command: &str) {
    let status = Command::new("sh").args(["-ec", command]).status().unwrap();
    assert!(status.success(), "{command}");
}

/// Keeps the web server running.
pub struct Origin {
    _server: Killed,
    _namespace: Killed,
}

impl Origin {
    pub async fn start(dir: &Path) -> Self {
        let site = dir.join("site");
        fs::create_dir(&site).unwrap();
        fs::write(site.join("tool"), "tool\n").unwrap();
        let holder = Killed(
            Command::new("unshare")
                .args(["--net", "sleep", "infinity"])
                .spawn()
                .unwrap(),
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        let pid = holder.0.id();
        // An earlier test can leave the device for a short time.
        run(&format!(
            "ip link set lo up
             ip link delete zorva-test 2>/dev/null || true
             ip link add zorva-test type veth peer name eth0 netns {pid}
             ip address add {HOST}/24 dev zorva-test
             ip link set zorva-test up"
        ));
        let namespace = PathBuf::from(format!("/proc/{pid}/ns/net"));
        let (success, text) = run_in(
            &namespace,
            &format!("ip address add {ORIGIN}/24 dev eth0 && ip link set eth0 up"),
        );
        assert!(success, "{text}");
        let server = Killed(
            Command::new("nsenter")
                .arg(format!("--net={}", namespace.display()))
                .args(["python3", "-m", "http.server", "80", "--directory"])
                .arg(&site)
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
        Self {
            _server: server,
            _namespace: holder,
        }
    }
}
