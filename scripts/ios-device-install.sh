#!/usr/bin/env bash
# Builds QuantumShield for a real iPhone or iPad, signed by your Apple Developer team (a free
# Personal Team works), installs it on a device connected by cable, and starts it.
#
# Once, before the first run:
#   1. Sign in to Xcode with your Apple ID: Xcode > Settings > Accounts > +.
#   2. Connect the device by cable, unlock it, and tap Trust.
#   3. On the device, turn on Developer Mode (Settings > Privacy & Security > Developer Mode; it is
#      listed once the device has been connected to this Mac) and let it restart.
# After the first install, iOS will not open the app until you trust your developer certificate on
# the device: Settings > General > VPN & Device Management.
#
# Apps signed by a free Personal Team stop opening after 7 days: run this again to reinstall.
# Installing over the app keeps its data (identity, paired devices, received files).
#
# Usage: scripts/ios-device-install.sh [DEVICE]
#   DEVICE                  the device's name or identifier (`xcrun devicectl list devices`).
#                           Without it: the only iPhone or iPad connected.
#   APPLE_DEVELOPMENT_TEAM  the team ID to sign with. Without it: the only team signed in to Xcode.
set -euo pipefail
cd "$(dirname "$0")/.."

bundle_id="app.quantumshield.desktop"
wanted="${1:-}"

# The device: physical, iOS or iPadOS, paired with this Mac.
devices="$(mktemp)"
trap 'rm -f "$devices"' EXIT
xcrun devicectl list devices -q -j "$devices" >/dev/null
device="$(python3 -I - "$devices" "$wanted" <<'EOF'
import json, sys
path, wanted = sys.argv[1], sys.argv[2]
found = []
for d in json.load(open(path))["result"]["devices"]:
    hw, props, conn = d.get("hardwareProperties", {}), d.get("deviceProperties", {}), d.get("connectionProperties", {})
    if hw.get("reality") != "physical" or hw.get("platform") != "iOS":
        continue
    names = {d.get("identifier"), hw.get("udid"), hw.get("serialNumber"), props.get("name")}
    if wanted and wanted not in names:
        continue
    found.append((d["identifier"], props.get("name", "?"), conn.get("pairingState"), props.get("developerModeStatus")))
if not found:
    sys.exit("No iPhone or iPad found" + (f" called {wanted!r}" if wanted else "") + ". Connect it by cable, unlock it, "
             "tap Trust, and check that `xcrun devicectl list devices` lists it.")
if len(found) > 1:
    sys.exit("More than one device is connected; name one:\n" + "\n".join(f"  {n}  ({i})" for i, n, _, _ in found))
ident, name, pairing, devmode = found[0]
if pairing != "paired":
    sys.exit(f"{name} is not paired with this Mac: unlock it, tap Trust when it asks, then run this again.")
if devmode not in (None, "enabled"):
    sys.exit(f"Developer Mode is off on {name}: Settings > Privacy & Security > Developer Mode, then let it restart.")
print(ident)
print(f"device: {name}", file=sys.stderr)
EOF
)"

# The team: as given, or the only one signed in to Xcode.
team="${APPLE_DEVELOPMENT_TEAM:-}"
if [ -z "$team" ]; then
  team="$(defaults export com.apple.dt.Xcode - | python3 -I -c '
import plistlib, sys
prefs = plistlib.loads(sys.stdin.buffer.read())
teams = {}
for key in ("IDEProvisioningTeamByIdentifier", "IDEProvisioningTeams"):
    for account_teams in prefs.get(key, {}).values():
        for t in account_teams:
            teams[t["teamID"]] = t.get("teamName", "?") + (" (Personal Team)" if t.get("isFreeProvisioningTeam") else "")
if not teams:
    sys.exit("No Apple ID is signed in to Xcode: Xcode > Settings > Accounts > +, then run this again.")
if len(teams) > 1:
    sys.exit("Xcode has more than one team; choose one with APPLE_DEVELOPMENT_TEAM=<team ID>:\n"
             + "\n".join(f"  {i}  {n}" for i, n in teams.items()))
team_id, = teams
print(team_id)
')"
fi
echo "team: $team"

# Build (release) and sign. Tauri writes the team into the Xcode project for the build; the two
# files it changes are put back afterwards, so the team ID stays out of the repository.
cd apps/desktop
[ -d node_modules ] || npm ci
gen="src-tauri/gen/apple"
saved="$(mktemp -d)"
cp "$gen/quantumshield-desktop.xcodeproj/project.pbxproj" "$gen/ExportOptions.plist" "$saved/"
cleanup() {
  cp "$saved/project.pbxproj" "$gen/quantumshield-desktop.xcodeproj/project.pbxproj"
  cp "$saved/ExportOptions.plist" "$gen/ExportOptions.plist"
  rm -rf -- "${saved:?}"
  rm -f -- "$devices"
}
trap cleanup EXIT
rm -f -- "$gen/build/arm64/QuantumShield.ipa"
APPLE_DEVELOPMENT_TEAM="$team" LANG="${LANG:-en_US.UTF-8}" npx tauri ios build --target aarch64 --export-method debugging --ci
ipa="$gen/build/arm64/QuantumShield.ipa"
[ -f "$ipa" ] || { echo "the build did not produce $ipa" >&2; exit 1; }
ditto -x -k "$ipa" "$saved/ipa"

xcrun devicectl device install app --device "$device" "$saved/ipa/Payload/QuantumShield.app"
if ! xcrun devicectl device process launch --device "$device" --terminate-existing "$bundle_id" >/dev/null 2>&1; then
  echo
  echo "Installed, but iOS did not open it. If this is the first install, trust your developer certificate"
  echo "on the device (Settings > General > VPN & Device Management), then open QuantumShield from the"
  echo "Home Screen."
  exit 0
fi
echo "Installed and started QuantumShield."
