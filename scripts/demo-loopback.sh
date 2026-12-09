#!/usr/bin/env bash
# Stage 3 demo: two QuantumShield installations on this machine pair over loopback TCP with an
# invitation, then exchange a message over a QSH session. Uses throwaway directories and
# demo passphrases; nothing touches the OS keystore.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"

cargo build --quiet --bin qs
QS=target/debug/qs
WORK=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$WORK"' EXIT
A="$WORK/alice" B="$WORK/bob"
PA="plinth quorum velvet gazebo tundra" PB="saffron lagoon trellis anvil mosaic"

wait_for() { # file pattern
  for _ in $(seq 1 600); do grep -q "$2" "$1" 2>/dev/null && return 0; sleep 0.1; done
  echo "timed out waiting for '$2' in $1" >&2; cat "$1" >&2; exit 1
}

echo "== create two identities (Argon2id, low-memory floor for the demo)"
QS_PASSPHRASE="$PA" $QS init --dir "$A" --name "Alice laptop" --low-memory
QS_PASSPHRASE="$PB" $QS init --dir "$B" --name "Bob desktop" --low-memory

echo; echo "== Alice shows an invitation; Bob joins with it"
QS_PASSPHRASE="$PA" $QS invite --dir "$A" --yes > "$WORK/invite.log" 2>&1 &
wait_for "$WORK/invite.log" '^QS1INV:'
INVITE=$(grep '^QS1INV:' "$WORK/invite.log")
QS_PASSPHRASE="$PB" $QS join --dir "$B" --invite "$INVITE" --yes
wait
echo "-- Alice's side:"; grep -v '^QS1INV:' "$WORK/invite.log"

ID_A=$(QS_PASSPHRASE="$PA" $QS show --dir "$A" | awk '/^device id:/ {print $3}')
ID_B=$(QS_PASSPHRASE="$PB" $QS show --dir "$B" | awk '/^device id:/ {print $3}')

echo; echo "== Alice waits for Bob; Bob sends a message"
QS_PASSPHRASE="$PA" $QS listen --dir "$A" --peer "${ID_B:0:12}" > "$WORK/listen.log" 2>&1 &
wait_for "$WORK/listen.log" '^listening on '
ADDR=$(awk '/^listening on / {print $3}' "$WORK/listen.log")
QS_PASSPHRASE="$PB" $QS send --dir "$B" --peer "${ID_A:0:12}" --connect "$ADDR" --message "Hello from Bob"
wait
echo "-- Alice's side:"; cat "$WORK/listen.log"

echo; echo "== Alice's paired devices"
QS_PASSPHRASE="$PA" $QS peers --dir "$A"
