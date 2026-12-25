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
# Takes all of them at once and waits one minute in all: any account can put up
# processes that look like the daemon and ignore SIGTERM, which must not make
# the package manager wait a minute for each.
stop_daemons() {
    for pid in "$@"; do
        kill -TERM "$pid" 2>/dev/null || true
    done
    tries=0
    for pid in "$@"; do
        while readlink "/proc/$pid/exe" >/dev/null 2>&1; do
            tries=$((tries + 1))
            if [ "$tries" -gt 600 ]; then
                echo "voult: the daemon (process $pid) is still busy and was left running." >&2
                break
            fi
            sleep 0.1
        done
    done
}
