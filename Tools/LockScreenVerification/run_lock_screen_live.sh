#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
#
# Locks the screen once and reports what the agent actually did, so the `loginwindow` half of
# face unlock is verified instead of assumed.
#
#   bash Tools/LockScreenVerification/run_lock_screen_live.sh [seconds-to-wait]
#
# What happens: after a short countdown the session locks (the same call the Apple menu uses),
# RecognizeMe shows its island and looks at the camera, and the screen unlocks without a password
# if your face matches. The password field is always there as a fallback — type it if nothing
# happens. Either way the script prints the agent's own event log for the window it watched.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
APP_PATH="/Applications/RecognizeMe.app"
BINARY="$APP_PATH/Contents/MacOS/RecognizeMe"
EVENTS="$HOME/Library/Application Support/RecognizeMe/agent-events.jsonl"
WAIT_SECONDS="${1:-120}"
COUNTDOWN=5

CGSESSION="/System/Library/CoreServices/Menu Extras/User.menu/Contents/Resources/CGSession"

fail() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

[[ -x "$BINARY" ]] || fail "$BINARY is missing; install the app first"
[[ -f "$EVENTS" ]] || fail "the agent event log is missing: $EVENTS"
pgrep -x RecognizeMe >/dev/null 2>&1 || fail "RecognizeMe is not running"

lock_state() {
    # The app already asks the window server; `--status` exposes the same answer, so the script
    # does not reimplement lock detection (CGSSessionScreenIsLocked is not published on every
    # macOS release, and reading it from ioreg is not portable). Prints true/false, or nothing
    # when the query itself failed.
    "$BINARY" --status 2>/dev/null | grep -o '"screenLockedNow" : [a-z]*' | awk '{print $3}' | tr -d ','
}

screen_is_locked() {
    [[ "$(lock_state)" == "true" ]]
}

screen_is_unlocked() {
    # Only an explicit "false" counts: while the session is locked a fresh process may fail to
    # answer, and silence must not be mistaken for a successful unlock.
    [[ "$(lock_state)" == "false" ]]
}

# macOS 26 removed CGSession, so the display-sleep route is the supported way to lock a session
# whose "require password" delay is immediate (sysadminctl -screenLock status says so).
lock_screen() {
    if [[ -x "$CGSESSION" ]]; then
        "$CGSESSION" -suspend
        return 0
    fi
    pmset displaysleepnow
}

camera_state="$("$BINARY" --request-camera-access 2>/dev/null | grep -o '"cameraState" : "[a-z]*"' | cut -d'"' -f4)"
[[ "$camera_state" == "authorized" ]] || fail "camera is \"$camera_state\", not authorized"

if screen_is_locked; then
    fail "the screen is already locked; unlock it and run the script again"
fi

cat <<EOF
This test locks the screen once.

  1. In $COUNTDOWN seconds the session locks.
  2. Look at the camera; the island appears at the top of the screen.
  3. If the face matches, the screen unlocks by itself.
  4. If nothing happens within ~20 s, type your password as usual — the script still reports
     everything the agent did, including a refusal reason.
  5. The script stops watching after ${WAIT_SECONDS}s.

Press Control-C now to skip the test.
EOF

for remaining in $(seq "$COUNTDOWN" -1 1); do
    printf '  locking in %s...\n' "$remaining"
    sleep 1
done

before_lines="$(wc -l < "$EVENTS")"
lock_screen
locked_at="$(date +%s)"

# Wait for the lock to actually register before watching for the unlock. If nothing locked, the
# run is pointless — say so instead of reporting a fake success.
printf '\n==> Waiting for the screen to lock...\n'
lock_seen=0
deadline=$(( $(date +%s) + 20 ))
while (( $(date +%s) < deadline )); do
    if screen_is_locked; then
        lock_seen=1
        break
    fi
    printf '  press Control-Command-Q if the screen did not lock by itself\n'
    sleep 2
done

if (( lock_seen == 0 )); then
    printf '\n==> The screen never locked, so there is nothing to verify. Lock it manually\n'
    printf '    (Control-Command-Q) and run the script again.\n'
    exit 1
fi

printf '==> Screen locked. Watching for an unlock (up to %ss)...\n' "$WAIT_SECONDS"
unlocked=0
while true; do
    now="$(date +%s)"
    if (( now - locked_at >= WAIT_SECONDS )); then
        break
    fi
    if screen_is_unlocked; then
        unlocked=1
        break
    fi
    sleep 2
done

elapsed=$(( $(date +%s) - locked_at ))
printf '\n==> Screen %s after %ss\n\n' "$([[ $unlocked -eq 1 ]] && echo unlocked || echo still-locked)" "$elapsed"

printf '==> Agent events during the lock\n'
tail -n +$((before_lines + 1)) "$EVENTS" | python3 -c '
import json
import sys

# Names as recorded by LockScreenUnlockAgent; the prefixes cover the whole lock cycle without
# pinning the script to one exact version of the vocabulary.
prefixes = (
    "lock_", "unlock_", "auth_", "password_", "prompt_", "camera_", "island_",
    "carousel_", "first_face", "dual_verdict", "confirmation_", "screensaver_",
    "escrow_", "agent_",
)

seen = 0
skipped = 0
for line in sys.stdin:
    try:
        event = json.loads(line)
    except json.JSONDecodeError:
        continue
    name = event.get("event", "")
    if not name.startswith(prefixes):
        skipped += 1
        continue
    seen += 1
    print("  %-30s %s" % (name, event.get("detail", "")))

print("")
print("  (%d relevant events, %d unrelated)" % (seen, skipped))
if seen == 0:
    print("  no lock-screen events were recorded — attach this output to a bug report")
'

cat <<EOF

What a working unlock looks like:

  lock_cycle_begin              the agent noticed the lock and started its cycle
  island_wake_terminal_ready    the island is on screen and the camera is free
  auth_attempt_started          the camera loop is comparing faces
  dual_verdict_unlocked         the match passed both tiers
  password_injected_ok          the password reached the loginwindow field
  unlock_loop_succeeded         the screen came back without manual typing

A refusal is equally useful: "auth_attempt_failed" with a low score means the face was not
recognised, "screensaver_paused_camera" means something else held the camera, and
"lock_cycle_skipped_disabled" means the master switch or the lock-screen feature is off.
EOF
