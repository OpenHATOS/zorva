import os, json, subprocess, socket, time

root = "/tmp/users"
os.makedirs(root, exist_ok=True)
agent = "/tmp/zorvad"
sock = "/tmp/agent.sock"
os.makedirs("/var/lib/zorva", exist_ok=True)
with open("/var/lib/zorva/osv.json", "w") as f:
    json.dump(
        [
            {
                "id": f"CVE-2026-{12340+i}",
                "affected": [
                    {
                        "package": {
                            "name": f"org.example.User{uid}",
                            "ecosystem": "Flatpak",
                        },
                        "versions": ["1.0"],
                    }
                ],
            }
            for i, uid in enumerate((1001, 1002))
        ],
        f,
    )


def run(uid, *command):
    base = f"{root}/{uid}"
    env = os.environ.copy()
    env.update(
        FLATPAK_USER_DIR=base + "/flatpak",
        XDG_DATA_HOME=base + "/data",
        XDG_CONFIG_HOME=base + "/config",
        XDG_CACHE_HOME=base + "/cache",
        ZORVA_USER_FLATPAK_SOCKET=sock,
    )
    result = subprocess.run(
        ["setpriv", f"--reuid={uid}", f"--regid={uid}", "--clear-groups", *command],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=90,
    )
    if result.returncode:
        raise RuntimeError(f"{command}: {result.stderr}")
    return result


def request(uid, endpoint):
    code = 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(("GET "+sys.argv[2]+" HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n").encode()); out=b""\nwhile True:\n p=s.recv(65536)\n if not p: break\n out+=p\nsys.stdout.buffer.write(out)'
    response = run(uid, "python3", "-c", code, sock, endpoint).stdout
    head, body = response.split("\n\n", 1)
    assert " 200 " in head, head
    return json.loads(body)


for uid in (1001, 1002):
    base = f"{root}/{uid}"
    os.makedirs(base, exist_ok=True)
    os.chown(base, uid, uid)
    run(
        uid,
        "flatpak",
        "--user",
        "remote-add",
        "--no-gpg-verify",
        "fixture",
        "file:///tmp/zorva-flatpak-repo",
    )
    run(
        uid,
        "flatpak",
        "--user",
        "install",
        "--noninteractive",
        "--no-deps",
        "--no-related",
        "fixture",
        f"org.example.User{uid}",
        "stable",
    )
    run(
        uid,
        "flatpak",
        "--user",
        "install",
        "--runtime",
        "--noninteractive",
        "--no-deps",
        "--no-related",
        "fixture",
        f"org.example.Runtime{uid}",
        "stable",
    )
    run(uid, "flatpak", "--user", "update", "--appstream", "fixture")
env = os.environ.copy()
env.update(
    MDM_SERVICE_SOCKET=sock,
    MDM_COLLECT_PACKAGES="false",
    MDM_RECONCILE_INTERVAL_SECS="0",
    MDM_SYNC_INTERVAL_SECS="0",
)
service = subprocess.Popen(
    [agent], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
)
try:
    for _ in range(100):
        if service.poll() is not None:
            raise RuntimeError(service.stderr.read().decode())
        if os.path.exists(sock):
            break
        time.sleep(0.1)
    else:
        raise RuntimeError("socket not ready")
    for uid in (1001, 1002):
        run(uid, agent, "--report-user-flatpaks")
    admin_inventory = request(0, "/v1/flatpaks")
    admin_vulns = request(0, "/v1/vulnerabilities")
    assert sorted(u["uid"] for u in admin_inventory["user_inventories"]) == [1001, 1002]
    assert sorted(f["package"] for f in admin_vulns["findings"]) == [
        "org.example.User1001",
        "org.example.User1002",
    ]
    for uid in (1001, 1002):
        inventory = request(uid, "/v1/flatpaks")
        vulns = request(uid, "/v1/vulnerabilities")
        users = inventory["user_inventories"]
        assert [u["uid"] for u in users] == [uid], users
        assert [(a["app_id"], a["version"]) for a in users[0]["apps"]] == [
            (f"org.example.User{uid}", "1.0")
        ]
        assert [r["runtime_id"] for r in users[0]["runtimes"]] == [
            f"org.example.Runtime{uid}"
        ]
        assert [f["package"] for f in vulns["findings"]] == [f"org.example.User{uid}"]
        assert [u["uid"] for u in vulns["user_flatpak_coverage"]] == [uid]
        assert vulns["user_flatpak_coverage"][0]["apps_unversioned"] == 0
        assert vulns["user_flatpak_coverage"][0]["runtimes_unversioned"] == 1
        print(f"PASS uid {uid}: isolated app, runtime, vulnerability and coverage")
finally:
    service.terminate()
    try:
        service.wait(timeout=5)
    except subprocess.TimeoutExpired:
        service.kill()
        service.wait()
