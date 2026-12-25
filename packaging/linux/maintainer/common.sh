# Processes running our installed program, also one already replaced on disk.
pids_of() {
    for p in /proc/[0-9]*; do
        case "$(readlink "$p/exe" 2>/dev/null || true)" in
        "/usr/bin/$1" | "/usr/bin/$1 (deleted)") echo "${p#/proc/}" ;;
        esac
    done
}

# The tray and the browser hosts hold nothing. The old tray also holds the lock
# that would keep a new one from starting.
stop_helpers() {
    for pid in $(pids_of voult-tray) $(pids_of voult-browser-host); do
        kill -TERM "$pid" 2>/dev/null || true
    done
}

# Never SIGKILL. SIGTERM makes voultd finish the request it is in, lock and
# exit, so a vault write is never cut off; one that does not leave stays.
stop_daemon() {
    kill -TERM "$1" 2>/dev/null || return 0
    tries=0
    while readlink "/proc/$1/exe" >/dev/null 2>&1; do
        tries=$((tries + 1))
        if [ "$tries" -gt 600 ]; then
            echo "voult: the daemon (process $1) is still busy and was left running." >&2
            echo "voult: choose Quit in the tray, then open Voult again." >&2
            return 1
        fi
        sleep 0.1
    done
}
