#!/bin/bash
# Shared implementation for the repository's start/stop helpers.

ssr_select_python() {
    local candidate resolved score best_score=0
    if [[ -n ${PYTHON:-} ]]; then
        resolved=$(command -v "$PYTHON") || {
            printf 'Python executable not found: %s\n' "$PYTHON" >&2
            return 1
        }
        "$resolved" -c 'import sys; v = sys.version_info; sys.exit(0 if (v[0] == 2 and v[1] >= 6) or (v[0] == 3 and v[1] >= 3) else 1)' || {
            printf 'Unsupported Python executable: %s\n' "$resolved" >&2
            return 1
        }
        SSR_PYTHON=$resolved
        return 0
    fi
    for candidate in python3 python python2; do
        resolved=$(command -v "$candidate") || continue
        if "$resolved" -c 'import sys; v = sys.version_info; sys.exit(0 if (v[0] == 2 and v[1] >= 6) or (v[0] == 3 and v[1] >= 3) else 1)' 2>/dev/null; then
            SSR_PYTHON=$resolved
            return 0
        fi
    done
    # Some installations provide only a versioned name, such as python3.10.
    # Rank these by the interpreter's actual version, never lexicographically.
    local directory
    local -a directories
    IFS=: read -r -a directories <<< "$PATH"
    for directory in "${directories[@]}"; do
        for candidate in "${directory:-.}"/python3.* "${directory:-.}"/python2.*; do
            [[ -f $candidate && -x $candidate ]] || continue
            score=$("$candidate" -c 'import sys; v = sys.version_info; print(v[0] * 1000 + v[1] if (v[0] == 2 and v[1] >= 6) or (v[0] == 3 and v[1] >= 3) else 0)' 2>/dev/null) || continue
            case "$score" in ''|*[!0-9]*) continue ;; esac
            if (( score > best_score )); then
                best_score=$score
                SSR_PYTHON=$candidate
            fi
        done
    done
    if (( best_score > 0 )); then
        return 0
    fi
    printf 'Python not found on PATH; set PYTHON to a Python executable.\n' >&2
    return 1
}

ssr_limit_nofile() {
    local requested=${SSR_NOFILE:-512000} hard target
    case "$requested" in ''|*[!0-9]*)
        printf 'SSR_NOFILE must be a positive integer.\n' >&2
        return 1 ;;
    esac
    if [[ $requested == 0 ]]; then
        printf 'SSR_NOFILE must be a positive integer.\n' >&2
        return 1
    fi
    hard=$(ulimit -H -n) || return 1
    target=$requested
    if [[ $hard != unlimited ]] && (( requested > hard )); then
        target=$hard
        printf 'File descriptor limit capped at hard limit %s (requested %s).\n' "$hard" "$requested" >&2
    fi
    if ! ulimit -S -n "$target"; then
        printf 'Unable to set the soft file descriptor limit to %s.\n' "$target" >&2
        return 1
    fi
}

ssr_lock() {
    SSR_PID_FILE="$SSR_SCRIPT_DIR/.ssr.pid"
    SSR_SERVER_PATH="$SSR_SCRIPT_DIR/server.py"
    SSR_LOCK_DIR="$SSR_PID_FILE.lock"
    if ! mkdir "$SSR_LOCK_DIR" 2>/dev/null; then
        printf 'Another start/stop operation holds %s.\n' "$SSR_LOCK_DIR" >&2
        return 1
    fi
    trap 'rmdir "$SSR_LOCK_DIR"' EXIT
}

ssr_pid_running() {
    local state
    kill -0 "$1" 2>/dev/null || return 1
    state=$(ps -p "$1" -o stat=) || return 1
    [[ $state != Z* ]]
}

ssr_stop() {
    [[ -f $SSR_PID_FILE ]] || return 0
    local pid command attempt
    IFS= read -r pid < "$SSR_PID_FILE" || return 1
    case "$pid" in ''|*[!0-9]*|0|1)
        printf 'Invalid PID file: %s\n' "$SSR_PID_FILE" >&2
        return 1 ;;
    esac
    if ! ssr_pid_running "$pid"; then
        rm -f "$SSR_PID_FILE"
        return 0
    fi
    command=$(ps -p "$pid" -o args=) || return 1
    case "$command" in
        *" $SSR_SERVER_PATH"|*" $SSR_SERVER_PATH "*) ;;
        *) printf 'PID %s is not this checkout\047s server; refusing to stop it.\n' "$pid" >&2
           return 1 ;;
    esac
    kill "$pid" || return 1
    for ((attempt=0; attempt<100; attempt++)); do
        if ! ssr_pid_running "$pid"; then
            rm -f "$SSR_PID_FILE"
            return 0
        fi
        sleep 0.1
    done
    printf 'Server PID %s did not stop within 10 seconds.\n' "$pid" >&2
    return 1
}

ssr_start() {
    local log_file=$1 pid status
    shift
    ssr_select_python || return 1
    ssr_limit_nofile || return 1
    ssr_lock || return 1
    ssr_stop || return 1
    umask 077
    nohup "$SSR_PYTHON" "$SSR_SERVER_PATH" "$@" >> "$log_file" 2>&1 < /dev/null &
    pid=$!
    if ! printf '%s\n' "$pid" > "$SSR_PID_FILE"; then
        kill "$pid" 2>/dev/null
        wait "$pid" 2>/dev/null
        return 1
    fi
    sleep 1
    if ! ssr_pid_running "$pid"; then
        wait "$pid"
        status=$?
        rm -f "$SSR_PID_FILE"
        printf 'Server exited during startup (status %s); check %s.\n' "$status" "$log_file" >&2
        [[ $status != 0 ]] && return "$status"
        return 1
    fi
    printf 'Started server with PID %s.\n' "$pid"
}
