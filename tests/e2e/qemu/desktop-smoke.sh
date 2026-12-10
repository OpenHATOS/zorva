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
DISPLAY=":$(cat "$desktop_dir/display")"
export DISPLAY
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

    if [[ "${ZORVA_TEST_DESKTOP_VIEWS:-0}" == 1 ]]; then
        # OCR each button separately because the window mixes normal and reverse text.
        export OMP_THREAD_LIMIT=1
        window_text() {
            local box width height left top label
            import -window "$window" "$desktop_dir/window.png"
            magick "$desktop_dir/window.png" -resize 200% -colorspace gray "$desktop_dir/text.png"
            tesseract "$desktop_dir/text.png" stdout --psm 11 tsv 2>/dev/null >"$desktop_dir/window.tsv"
            magick "$desktop_dir/window.png" -fuzz 9% -fill black +opaque '#5865f2' \
                -fill white -opaque '#5865f2' -define connected-components:area-threshold=420 \
                -define connected-components:verbose=true -connected-components 4 null: |
                awk '$5 == "srgb(255,255,255)" {print $2}' |
                while read -r box; do
                    [[ "$box" =~ ^([0-9]+)x([0-9]+)\+([0-9]+)\+([0-9]+)$ ]] || continue
                    width="${BASH_REMATCH[1]}"
                    height="${BASH_REMATCH[2]}"
                    left="${BASH_REMATCH[3]}"
                    top="${BASH_REMATCH[4]}"
                    magick "$desktop_dir/window.png" -crop "$box" +repage -resize 300% \
                        -colorspace gray -negate "$desktop_dir/button.png"
                    label="$(tesseract "$desktop_dir/button.png" stdout --psm 7 2>/dev/null)"
                    printf '%s\t%s\t%s\n' "$((left + width / 2))" "$((top + height / 2))" "$label"
                done >"$desktop_dir/buttons.tsv"
        }
        wait_for_text() {
            local expected="$1" file="$2" column="$3"
            for _ in $(seq 1 12); do
                window_text
                if awk -F '\t' -v value="$expected" -v col="$column" \
                    '$col == value { found=1 } END { exit !found }' "$desktop_dir/$file"; then
                    return 0
                fi
                sleep 0.3
            done
            echo "error: the Zorva window did not render '$expected'" >&2
            cp "$desktop_dir/window.png" /tmp/zorva-desktop-failure.png
            cut -f "$column" "$desktop_dir/$file" | sed '/^$/d' >&2
            return 1
        }
        click_button() {
            local x y
            wait_for_text "$1" buttons.tsv 3
            read -r x y < <(awk -F '\t' -v label="$1" '$3 == label { print $1, $2; exit }' "$desktop_dir/buttons.tsv")
            xdotool mousemove --window "$window" "$x" "$y" click 1
        }
        view_rule_id="$(sudo zorva-cli protect rules block fqdn view-fixture.zorva.test --json | jq -er '.id')"
        for button in 'Recent events' Quarantine 'Custom rules'; do
            click_button "$button"
            if [[ "$button" == 'Custom rules' ]]; then
                wait_for_text view-fixture.zorva.test window.tsv 12
            fi
            click_button 'Close details'
        done
        sudo zorva-cli protect rules remove "$view_rule_id" >/dev/null
        echo "  The Fedora user opened and closed all three protection views and saw the custom rule."
    fi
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
