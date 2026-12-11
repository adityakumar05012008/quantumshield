#!/usr/bin/env bash
# Runs the Rust crates' tests inside an iOS Simulator: each test binary is built for
# aarch64-apple-ios-sim and started in the simulator with `xcrun simctl spawn`. This checks that
# the engine (QUIC on loopback, pairing, transfers, files, the post-quantum primitives) works on
# iOS, which the macOS tests cannot show.
#
# Not run: qs-cli (its tests start `qs` processes, which iOS apps cannot do) and qs-fuzz.
#
# Usage: scripts/ios-sim-test.sh [SIMULATOR-UDID]
#   Without a UDID: the first booted simulator, or else the first available iPhone, booted.
set -euo pipefail
cd "$(dirname "$0")/.."

udid="${1:-}"
first_iphone() {
  xcrun simctl list devices "$1" -j | python3 -I -c '
import json, sys
for runtime, devices in json.load(sys.stdin)["devices"].items():
    if "iOS" not in runtime:
        continue
    for d in devices:
        if d["name"].startswith("iPhone"):
            print(d["udid"])
            sys.exit(0)'
}
if [ -z "$udid" ]; then
  udid="$(first_iphone booted)"
fi
if [ -z "$udid" ]; then
  udid="$(first_iphone available)"
  [ -n "$udid" ] || { echo "no iPhone simulator available" >&2; exit 1; }
  xcrun simctl boot "$udid"
fi
xcrun simctl bootstatus "$udid" -b >/dev/null
echo "simulator: $udid"

list="$(mktemp)"
trap 'rm -f "$list"' EXIT
cargo test --workspace --exclude qs-cli --exclude qs-fuzz --target aarch64-apple-ios-sim --no-run --message-format=json \
  | python3 -I -c '
import json, sys
for line in sys.stdin:
    try:
        m = json.loads(line)
    except ValueError:
        continue
    if m.get("reason") == "compiler-artifact" and m.get("executable") and m.get("profile", {}).get("test"):
        print(m["target"]["name"], m["executable"])' >"$list"

failed=()
while read -r name exe; do
  echo "== $name"
  if ! xcrun simctl spawn "$udid" "$exe" </dev/null; then
    failed+=("$name")
  fi
done <"$list"

if [ "${#failed[@]}" -gt 0 ]; then
  echo "failed in the simulator: ${failed[*]}" >&2
  exit 1
fi
echo "all test binaries passed in the simulator"
