#!/usr/bin/env bash
set -euo pipefail
desktop_dir="$(mktemp -d)"
Xvfb -displayfd 3 -screen 0 1024x768x24 -nolisten tcp \
    3>"$desktop_dir/display" >"$desktop_dir/xvfb.log" 2>&1 &
xvfb_pid=$!
trap 'kill "$xvfb_pid" 2>/dev/null || true; rm -rf "$desktop_dir"' EXIT
for _ in $(seq 1 20); do
    [[ -s "$desktop_dir/display" ]] && break
    sleep 0.2
done
if [[ ! -s "$desktop_dir/display" ]]; then
    cat "$desktop_dir/xvfb.log" >&2
    exit 1
fi
export DISPLAY=":$(cat "$desktop_dir/display")"
test "$(readlink -f /usr/bin/mdm-gui)" = /usr/bin/zorva
gio launch /usr/share/applications/org.openhatos.zorva.desktop >"$desktop_dir/zorva.log" 2>&1
if ! window="$(timeout 20 xdotool search --sync --onlyvisible --name '^Zorva$')"; then
    cat "$desktop_dir/zorva.log" >&2
    exit 1
fi
echo "  The Fedora desktop launcher opened the Zorva window before enrolment."

if [[ $# -eq 0 ]]; then
    notifier=/etc/xdg/autostart/org.openhatos.zorva.notifier.desktop
    desktop-file-validate "$notifier"
    grep -Fx 'Exec=/usr/bin/zorva --notifier' "$notifier" >/dev/null
    dbus-run-session -- bash -s <<'NOTIFIER'
set -euo pipefail
/usr/bin/zorva --notifier &
notifier_pid=$!
trap 'kill "$notifier_pid" 2>/dev/null || true; wait "$notifier_pid" 2>/dev/null || true' EXIT
tray_property() {
    gdbus call --session --dest org.openhatos.Zorva.Notifier \
        --object-path /StatusNotifierItem --method org.freedesktop.DBus.Properties.Get \
        org.kde.StatusNotifierItem "$1"
}
for _ in $(seq 1 30); do
    if tray_property IconName 2>/dev/null | grep -Eq 'security-(high|medium)'; then
        break
    fi
    sleep 1
done
tray_property IconName | grep -Eq 'security-(high|medium)'
NOTIFIER
    echo "  The packaged notifier displayed standalone protection status on the session bus."

    rule=/etc/polkit-1/rules.d/49-zorva-vm-protection-read.rules
    trap 'sudo rm -f "$rule"; kill "$xvfb_pid" 2>/dev/null || true; rm -rf "$desktop_dir"' EXIT
    sudo tee "$rule" >/dev/null <<'RULE'
polkit.addRule(function(action, subject) {
    if (action.id === "org.openhatos.zorva.protection.read" && subject.user === "fedora") {
        return polkit.Result.YES;
    }
});
RULE
    socket=/run/zorva/zorva.sock
    for _ in $(seq 1 20); do
        if curl -fsS --unix-socket "$socket" http://localhost/v1/protect/events >/dev/null; then
            break
        fi
        sleep 0.2
    done
    for view in events quarantine rules; do
        curl -fsS --unix-socket "$socket" "http://localhost/v1/protect/$view" |
            jq -e 'type == "array"' >/dev/null
    done
    echo "  The Fedora device user read protection details after Polkit authorization."
    exit 0
fi

# The fixture grants the device user the action normally approved by a desktop Polkit agent.
code_file="$1"
rule=/etc/polkit-1/rules.d/49-zorva-vm-enrolment.rules
trap 'sudo rm -f "$rule"; rm -f "$code_file"; kill "$xvfb_pid" 2>/dev/null || true; rm -rf "$desktop_dir"' EXIT
sudo tee "$rule" >/dev/null <<'RULE'
polkit.addRule(function(action, subject) {
    if (action.id === "org.openhatos.zorva.enroll" && subject.user === "fedora") {
        return polkit.Result.YES;
    }
});
RULE
for _ in $(seq 1 20); do
    if pkcheck --action-id org.openhatos.zorva.enroll --process "$$"; then break; fi
    sleep 0.2
done
pkcheck --action-id org.openhatos.zorva.enroll --process "$$"
xdotool windowfocus --sync "$window"
xclip -selection clipboard "$code_file" >"$desktop_dir/clipboard.log" 2>&1
xdotool key --clearmodifiers --delay 250 ctrl+v Return
for _ in $(seq 1 30); do
    if zorva-cli status --json | jq -e '.device.enrollment == "enrolled"' >/dev/null; then
        echo "  The desktop app enrolled the mesh peer with a CA-pinned code."
        exit 0
    fi
    sleep 1
done
cat "$desktop_dir/zorva.log" >&2
sudo journalctl -u zorvad --no-pager -n 20
exit 1
