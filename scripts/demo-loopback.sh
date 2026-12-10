#!/usr/bin/env bash
# Demo: two QuantumShield installations on this machine pair with an invitation, then send a
# folder and a file over QUIC (hybrid post-quantum TLS) and QSH, and check the copies.
# Uses throwaway directories, demo passphrases and loopback only; nothing touches the OS
# keystore or the local network.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"

cargo build --quiet --bin qs
QS=target/debug/qs
WORK=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$WORK"' EXIT
A="$WORK/alice" B="$WORK/bob"
PA="plinth quorum velvet gazebo tundra" PB="saffron lagoon trellis anvil mosaic"
NET=(--bind 127.0.0.1 --port 0 --no-discovery)

wait_for() { # file pattern
  for _ in $(seq 1 600); do grep -q "$2" "$1" 2>/dev/null && return 0; sleep 0.1; done
  echo "timed out waiting for '$2' in $1" >&2; cat "$1" >&2; exit 1
}

echo "== create two identities (Argon2id, low-memory floor for the demo)"
QS_PASSPHRASE="$PA" $QS init --dir "$A" --name "Alice laptop" --low-memory
QS_PASSPHRASE="$PB" $QS init --dir "$B" --name "Bob desktop" --low-memory

echo; echo "== Alice shows an invitation; Bob joins with it (both confirm the fingerprints)"
QS_PASSPHRASE="$PA" $QS invite --dir "$A" "${NET[@]}" --yes > "$WORK/invite.log" 2>&1 &
wait_for "$WORK/invite.log" '^QS1INV:'
INVITE=$(grep '^QS1INV:' "$WORK/invite.log")
QS_PASSPHRASE="$PB" $QS join --dir "$B" "${NET[@]}" --invite "$INVITE" --yes
wait
echo "-- Alice's side:"; grep -v '^QS1INV:' "$WORK/invite.log"

ID_A=$(QS_PASSPHRASE="$PA" $QS show --dir "$A" | awk '/^device id:/ {print $3}')
ID_B=$(QS_PASSPHRASE="$PB" $QS show --dir "$B" | awk '/^device id:/ {print $3}')

echo; echo "== Alice receives (accepting from Bob); Bob sends a folder and a 5 MB file"
mkdir -p "$WORK/outbox/photos"
head -c 5000000 /dev/urandom > "$WORK/outbox/big.bin"
echo "first" > "$WORK/outbox/photos/1.txt"; echo "second" > "$WORK/outbox/photos/2.txt"
QS_PASSPHRASE="$PA" $QS receive --dir "$A" "${NET[@]}" --accept-from "${ID_B:0:12}" --once > "$WORK/receive.log" 2>&1 &
wait_for "$WORK/receive.log" '^listening on '
ADDR=$(awk '/^listening on / {print $3}' "$WORK/receive.log")
QS_PASSPHRASE="$PB" $QS send --dir "$B" "${NET[@]}" "${ID_A:0:12}" "$WORK/outbox/big.bin" "$WORK/outbox/photos" --connect "$ADDR" --note "demo"
wait
echo "-- Alice's side:"; cat "$WORK/receive.log"

echo; echo "== check the copies"
cmp "$WORK/outbox/big.bin" "$A/downloads/big.bin" && echo "big.bin identical"
diff -r "$WORK/outbox/photos" "$A/downloads/photos" && echo "photos/ identical"
