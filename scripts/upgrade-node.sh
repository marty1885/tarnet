#!/bin/sh
# Upgrade tarnetd on a node that may only be reachable over tarnet itself.
#
#   upgrade-node.sh check   <dir>             look, change nothing
#   upgrade-node.sh try     <dir> [minutes]   run the new version on trial (default 15)
#   upgrade-node.sh status
#   upgrade-node.sh confirm                   keep it
#   upgrade-node.sh cancel                    go back now
#
# <dir> holds the new `tarnetd` and `tarnet`. `try` returns at once; the rest
# happens in the background, because restarting the daemon cuts the SSH session
# that started it. Reconnect OVER TARNET and run `confirm`: that is the proof
# that the node can still be reached. Without it the old version comes back.
#
# During the trial only the running process is new. The file on disk is the old
# version again, so a crash, a power cut or a reboot also ends in the old one,
# even if this script is gone. (Except in the moment between the two renames.)
#
# The data directory, identity keys included, is copied to ~/.tarnet-upgrade
# (readable by you only) for the trial, and the copy deleted afterwards.
#
# Works with tarnetd as a systemd service (system or user) or a launchd agent.
set -u
HEALTH_SECS=${HEALTH_SECS:-180}    # the new version must have a link by then
W=${TARNET_UPGRADE_DIR:-$HOME/.tarnet-upgrade}
ME=$(id -u)

die() { echo "error: $*" >&2; exit 1; }
say() { echo "$(date '+%H:%M:%S') $*" >> "$W/log"; }
state() { echo "$*" > "$W/state.tmp" && mv "$W/state.tmp" "$W/state"; say "state: $*"; sync; }

# --- the supervisor ---------------------------------------------------------
sctl() {
    case $KIND in
        user) XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-/run/user/$ME} systemctl --user "$@" ;;
        *) if [ "$ME" = 0 ]; then systemctl "$@"; else sudo -n systemctl "$@"; fi ;;
    esac
}
daemon_pid() {    # prints nothing when it is not running
    case $KIND in
        launchd) launchctl list "$UNIT" 2>/dev/null | sed -n 's/.*"PID" = \([0-9]*\);.*/\1/p' ;;
        *) sctl show -p MainPID --value "$UNIT" | grep -vx 0 ;;
    esac
}
daemon_stop() {
    case $KIND in
        launchd)
            launchctl bootout "gui/$ME/$UNIT" 2>/dev/null
            i=0; while launchctl list "$UNIT" >/dev/null 2>&1 && [ $i -lt 30 ]; do sleep 1; i=$((i+1)); done ;;
        *) sctl stop "$UNIT" ;;
    esac
}
daemon_start() {
    case $KIND in
        launchd) launchctl bootstrap "gui/$ME" "$PLIST" ;;
        # A version that crashed repeatedly must not use up the old one's starts.
        *) sctl reset-failed "$UNIT" 2>/dev/null; sctl start "$UNIT" ;;
    esac
}
links() {    # number of linked peers; 0 when the daemon doesn't answer
    "$W/new/tarnet" status --socket "$SOCK" 2>/dev/null </dev/null | grep -c ' idle ' || true
}

# --- what is running here ---------------------------------------------------
discover() {
    pid=${TARNETD_PID:-$(pgrep -o -x -u "$ME" tarnetd)}    # set TARNETD_PID if several run
    [ -n "$pid" ] || die "no tarnetd is running as this user"
    if [ "$(uname)" = Darwin ]; then
        KIND=launchd
        UNIT=$(launchctl list | awk -v p="$pid" '$1 == p { print $3 }')
        [ -n "$UNIT" ] || die "tarnetd (pid $pid) is not a launchd agent: nothing would restart it"
        PLIST=$(launchctl print "gui/$ME/$UNIT" | sed -n 's/^[[:space:]]*path = //p' | head -1)
        [ -f "$PLIST" ] || die "no plist for $UNIT"
        args=$(ps -o args= -p "$pid"); BIN=${args%% *}
    else
        cg=$(tail -1 "/proc/$pid/cgroup"); UNIT=${cg##*/}; PLIST=
        case $UNIT in *.service) ;; *) die "tarnetd (pid $pid) is not a systemd service: nothing would restart it" ;; esac
        case $cg in */user@*) KIND=user ;; *) KIND=system ;; esac
        sctl show -p MainPID "$UNIT" >/dev/null 2>&1 || die "cannot control $UNIT (needs passwordless sudo for systemctl)"
        case $(sctl is-enabled "$UNIT" 2>/dev/null) in enabled*|static|linked*) ;; *) die "$UNIT is not enabled: a reboot would leave the node without tarnet" ;; esac
        args=$(tr '\0' ' ' < "/proc/$pid/cmdline"); BIN=$(readlink "/proc/$pid/exe")
    fi
    [ "$(daemon_pid)" = "$pid" ] || die "$UNIT does not run pid $pid"
    [ -f "$BIN" ] || die "cannot find the running binary ($BIN)"
    [ -L "$BIN" ] && die "$BIN is a symlink"
    [ -w "$(dirname "$BIN")" ] || die "cannot write to $(dirname "$BIN")"
    DATA=${XDG_DATA_HOME:-$HOME/.local/share}/tarnet; SOCK=
    set -f; set -- $args; set +f
    while [ $# -gt 0 ]; do
        case $1 in --data-dir) DATA=${2:-} ;; --socket) SOCK=${2:-} ;; esac
        shift
    done
    SOCK=${SOCK:-$DATA/sock}
    [ -S "$SOCK" ] || die "no daemon socket at $SOCK"
    ls "$DATA"/*.key >/dev/null 2>&1 || die "no identity key in $DATA"
}

prepare() {    # check <dir>, and describe
    src=$1
    case $(cut -d' ' -f1 "$W/state" 2>/dev/null) in starting|trial|reverting)
        kill -0 "$(cat "$W/worker" 2>/dev/null)" 2>/dev/null && die "an upgrade is in progress: see 'status'" ;; esac
    discover
    for f in tarnetd tarnet; do
        [ -f "$src/$f" ] || die "$src/$f is missing"
        "$src/$f" --help >/dev/null 2>&1 || die "$src/$f does not run on this machine"
    done
    cmp -s "$src/tarnetd" "$BIN" && die "this version is already installed"
    need=$(( $(du -sk "$DATA" | cut -f1) + $(du -sk "$src" | cut -f1) * 3 ))
    free=$(df -Pk "$HOME" | awk 'NR == 2 { print $4 }')
    [ "$free" -gt "$need" ] || die "needs $need KiB in $HOME, has $free"
    n=$("$src/tarnet" status --socket "$SOCK" 2>/dev/null </dev/null | grep -c ' idle ')
    [ "$n" -gt 0 ] || die "the running daemon has no links (or the new tarnet can't talk to it): fix that first"
    echo "service  $UNIT ($KIND), pid $pid"
    echo "binary   $BIN"
    echo "data     $DATA ($(du -sh "$DATA" | cut -f1))"
    echo "links    $n"
}

# --- the background worker --------------------------------------------------
wait_links() {    # $1 seconds
    i=0
    while [ $i -lt "$1" ]; do
        [ "$(links)" -gt 0 ] && return 0
        sleep 3; i=$((i+3))
    done
    return 1
}
revert() {    # $* why. The old binary is already on disk.
    state "reverting: $*"
    cmp -s "$W/old/tarnetd" "$BIN" || { cp -p "$W/old/tarnetd" "$BIN.old" && mv "$BIN.old" "$BIN"; }
    daemon_stop; daemon_start
    if wait_links "$HEALTH_SECS"; then rm -rf "$W/data"; state "reverted: $*"; return; fi
    # Perhaps the new version left data that the old one can't read.
    say "the old version has no links; restoring its data"
    daemon_stop
    rm -rf "$W/data.bad"; mv "$DATA" "$W/data.bad" && cp -Rp "$W/data" "$DATA"
    daemon_start
    if wait_links "$HEALTH_SECS"; then state "reverted, data restored: $*"; else state "reverted, data restored, STILL NO LINKS: $*"; fi
}
worker() {
    . "$W/env"
    trap '' HUP
    sleep 2    # let the SSH session that started this print its last line
    daemon_stop
    # With the daemon stopped, so the copy is consistent.
    rm -rf "$W/data"; mkdir "$W/data"
    if ! (cd "$DATA" && tar cf - --exclude ./sock --exclude "./${SOCK##*/}" .) | (cd "$W/data" && tar xpf -) ; then
        daemon_start; state "reverted: could not back up $DATA"; return
    fi
    mv "$BIN.new" "$BIN"; daemon_start
    i=0; while [ -z "$(daemon_pid)" ] && [ $i -lt 20 ]; do sleep 1; i=$((i+1)); done
    trial=$(daemon_pid); sleep 1
    mv "$BIN.old" "$BIN"; sync    # from here any restart gives the old version
    if [ -z "$trial" ] || [ "$(daemon_pid)" != "$trial" ]; then revert "the new version did not stay up"; return; fi
    sick=$HEALTH_SECS; linked=
    state "trial: pid $trial, $MINUTES minutes to confirm"
    left=$((MINUTES * 60))
    while [ $left -gt 0 ]; do    # counted, not read off the clock: it may jump
        [ "$(daemon_pid)" = "$trial" ] || { revert "the new version stopped during the trial"; return; }
        [ -e "$W/cancel" ] && { revert "cancelled"; return; }
        if [ -e "$W/confirm" ]; then
            cp -p "$W/new/tarnetd" "$BIN.new" && mv "$BIN.new" "$BIN" || { revert "could not install the new version"; return; }
            cli=$(dirname "$BIN")/tarnet
            [ -f "$cli" ] && cp -p "$W/new/tarnet" "$cli.new" && mv "$cli.new" "$cli"
            rm -rf "$W/data"; state "confirmed"; return
        fi
        if [ -z "$linked" ]; then
            if [ "$(links)" -gt 0 ]; then linked=1; say "the new version has links"
            elif [ $sick -le 0 ]; then revert "the new version had no links after $HEALTH_SECS seconds"; return; fi
        fi
        sleep 2; left=$((left-2)); sick=$((sick-2))
    done
    revert "not confirmed within $MINUTES minutes"
}

case ${1:-} in
check) [ $# -eq 2 ] || die "usage: check <dir>"; prepare "$2"; echo "ready" ;;
try)
    [ $# -ge 2 ] || die "usage: try <dir> [minutes]"
    MINUTES=${3:-15}; case $MINUTES in ''|*[!0-9]*|0) die "minutes must be a positive number" ;; esac
    prepare "$2"
    mkdir -p "$W"; chmod 700 "$W"; rm -rf "$W/new" "$W/old" "$W/confirm" "$W/cancel"; mkdir "$W/new" "$W/old"
    cp "$2/tarnetd" "$2/tarnet" "$W/new/" && cp -p "$BIN" "$W/old/tarnetd" && cp -p "$0" "$W/run.sh" || die "copy failed"
    [ -f "$(dirname "$BIN")/tarnet" ] && cp -p "$(dirname "$BIN")/tarnet" "$W/old/"
    chmod 755 "$W/new/"*
    # Beside the target, so that the swaps are renames.
    cp -p "$W/new/tarnetd" "$BIN.new" && cp -p "$W/old/tarnetd" "$BIN.old" && cmp "$BIN.new" "$2/tarnetd" && cmp "$BIN.old" "$BIN" || die "copy failed"
    for v in KIND UNIT PLIST BIN DATA SOCK MINUTES HEALTH_SECS; do eval "printf \"%s='%s'\\n\" $v \"\$$v\""; done > "$W/env"
    : > "$W/log"; state "starting"
    setsid=$(command -v setsid || true)
    TARNET_UPGRADE_DIR=$W nohup $setsid sh "$W/run.sh" worker >> "$W/log" 2>&1 </dev/null &
    echo "started. This connection will drop. Reconnect over tarnet within $MINUTES minutes and run:"
    echo "  sh $W/run.sh confirm" ;;
worker) echo $$ > "$W/worker"; worker ;;
status) cat "$W/state" 2>/dev/null || die "no upgrade has been run here"; tail -8 "$W/log" ;;
confirm|cancel)
    case $(cat "$W/state" 2>/dev/null) in trial*) ;; *) die "nothing on trial: $(cat "$W/state" 2>/dev/null)" ;; esac
    kill -0 "$(cat "$W/worker")" 2>/dev/null || die "the background worker is gone"
    touch "$W/$1"
    [ "$1" = cancel ] && { echo "going back; this connection may drop"; exit; }
    i=0; while [ $i -lt 60 ]; do case $(cat "$W/state") in trial*) sleep 1; i=$((i+1)) ;; *) break ;; esac; done
    cat "$W/state"; [ "$(cat "$W/state")" = confirmed ] ;;
*) sed -n '2,/^set -u/s/^# \{0,1\}//p' "$0"; exit 2 ;;
esac
