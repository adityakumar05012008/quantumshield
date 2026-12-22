#!/usr/bin/env bash
# One half of a test with two machines on different networks (QS-DOC-05 §12). They know nothing
# of each other but one invitation, and nothing is set up: they pair, then each sends the other
# a file, over the internet, by way of the public relay servers the app uses.
#
#   two-networks.sh invite DIR        writes an invitation to DIR/invitation, waits for the other
#                                     machine, receives a file, then sends one
#   two-networks.sh join DIR          reads DIR/invitation, pairs, sends a file, then receives one
#
# .github/workflows/two-networks.yml runs both halves on GitHub's machines. By hand, copy the
# file DIR/invitation to the other machine within 10 minutes. It is a secret until it is used.
# The identities are throwaway ones, like the passphrase below. The output may be public, so it
# has no network address in it: the warnings, which can name some, go to DIR/*/warnings.log.
# shellcheck disable=SC2086 # NET is a list of options
set -euo pipefail
ROLE=$1 WORK=$2
QS=${QS:-target/release/qs}
KB=${KB:-1000}   # size of each file
NET=${NET:-}     # more options for qs, such as --no-discovery
export QS_PASSPHRASE="plinth quorum velvet gazebo tundra"
NAME="Machine $ROLE"
ME="$WORK/$ROLE"
mkdir -p "$ME"
START=$SECONDS

say() { echo "[$((SECONDS - START)) s] $*"; }

# The same file on both machines, so that each can check what arrives.
testfile() { # name
  mkdir -p "$ME/files"
  # `yes` ends with SIGPIPE, which is no failure here.
  { yes "$1: the other machine has this file as well." || true; } | head -c "$((KB * 1000))" > "$ME/files/$1"
}

other() { "$QS" peers --dir "$ME/data" | awk 'NR == 1 { print $1 }'; }

send() { # name
  testfile "$1"
  say "sending $1"
  "$QS" send --dir "$ME/data" $NET "$(other)" "$ME/files/$1" --wait 180 2>> "$ME/warnings.log" | grep -v " of "
}

receive() { # name
  testfile "$1"
  say "waiting for $1"
  "$QS" receive --dir "$ME/data" $NET --accept-from "$(other)" --once 2>> "$ME/warnings.log" | grep -v -e " of " -e "^listening on"
  cmp "$ME/files/$1" "$ME/data/downloads/$1"
  say "$1 is identical"
}

[ -d "$ME/data" ] || "$QS" init --dir "$ME/data" --name "$NAME" --low-memory > /dev/null

case $ROLE in
  invite)
    "$QS" invite --dir "$ME/data" $NET --yes > "$ME/invite.log" 2>&1 &
    for _ in $(seq 1 100); do
      grep '^QS1INV:' "$ME/invite.log" > "$WORK/invitation" && break
      sleep 0.1
    done
    [ -s "$WORK/invitation" ] || { echo "no invitation"; exit 1; }
    say "the invitation is ready"
    wait $! || { say "not paired"; exit 1; }
    say "paired"
    receive from-join.txt
    send from-invite.txt
    ;;
  join)
    "$QS" join --dir "$ME/data" $NET --invite "$(cat "$WORK/invitation")" --yes > "$ME/join.log" 2>&1 || {
      say "not paired: $(tail -1 "$ME/join.log")"
      exit 1
    }
    say "paired"
    send from-join.txt
    receive from-invite.txt
    ;;
esac
say "done"
